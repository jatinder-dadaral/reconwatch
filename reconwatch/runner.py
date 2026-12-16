"""Locating and running the external tools.

Every command is passed to subprocess as an argument list (never through a
shell), so a hostile hostname can never be interpreted as shell syntax.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path

# Set by the CLI's Ctrl-C handler. Running tools are stopped and remaining
# stages are skipped, but the report is still written.
STOP = threading.Event()

_PRINT_LOCK = threading.Lock()
_LOG_LOCK = threading.Lock()

# Where install.sh puts what apt does not package, then the home folders that
# earlier versions and a plain `go install` use. cron's PATH has none of them.
EXTRA_DIRS = [Path("/usr/local/bin"), Path.home() / "go" / "bin", Path.home() / ".local" / "bin"]

INSTALL_HINTS = {
    "amass": "sudo apt install amass",
    "subfinder": "sudo apt install subfinder",
    "assetfinder": "sudo apt install assetfinder   (or ./install.sh)",
    "alterx": "./install.sh   (builds it with Go; no apt package)",
    "puredns": "./install.sh   (builds it with Go; no apt package)",
    "massdns": "sudo apt install massdns   (needed by puredns)",
    "tlsx": "./install.sh   (builds it with Go; no apt package)",
    "naabu": "sudo apt install naabu   (or ./install.sh)",
    "arjun": "sudo apt install arjun   (or pipx install arjun)",
    "whois": "sudo apt install whois",
    "gau": "./install.sh   (builds it with Go; no apt package)",
    "dnsx": "sudo apt install dnsx",
    "httpx": "sudo apt install httpx-toolkit",
    "nmap": "sudo apt install nmap",
    "ffuf": "sudo apt install ffuf",
    "whatweb": "sudo apt install whatweb",
    "katana": "sudo apt install katana",
    "nuclei": "sudo apt install nuclei",
    "git": "sudo apt install git   (needed for --github)",
    "trufflehog": "sudo apt install trufflehog   (or see trufflesecurity/trufflehog; for --github)",
    "gitleaks": "sudo apt install gitleaks   (alternative secret scanner for --github)",
}


def say(msg: str = "") -> None:
    with _PRINT_LOCK:
        print(msg, flush=True)


def _which(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for d in EXTRA_DIRS:
        candidate = d / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _version_output(path: str) -> str:
    try:
        proc = subprocess.run([path, "-version"], capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout + proc.stderr


def find_tool(name: str) -> str | None:
    """Path of a tool, or None.

    On Kali `httpx` is usually an unrelated Python HTTP client and the
    ProjectDiscovery tool is installed as `httpx-toolkit`, so for httpx both
    names are tried and the version banner is checked.
    """
    if name != "httpx":
        return _which(name)
    for candidate in ("httpx-toolkit", "httpx"):
        path = _which(candidate)
        if path and "current version" in _version_output(path).lower():
            return path
    return None


def find_chrome() -> str | None:
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        path = shutil.which(name)
        if path:
            return path
    return None


@dataclass
class RunResult:
    returncode: int
    seconds: float
    interrupted: bool = False
    timed_out: bool = False
    reused: bool = False       # --resume: the command had already finished in the first attempt

    @property
    def status(self) -> str:
        if self.interrupted:
            return "interrupted"
        if self.timed_out:
            return "timed out (partial results kept)"
        return "ok" if self.returncode == 0 else f"failed (exit {self.returncode})"


def _stop(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def run(cmd: list[str], log_path: Path, *, stdin_file: Path | None = None,
        stdout_file: Path | None = None, timeout: float | None = None,
        heartbeat: float = 60.0, quiet: bool = False, env: dict | None = None) -> RunResult:
    """Run one tool. stderr goes to the pipeline log, stdout to `stdout_file`
    (or nowhere). The tool is stopped on timeout or when STOP is set.
    `quiet` drops stderr, for tools that draw progress bars on it."""
    start = time.monotonic()
    with _LOG_LOCK, open(log_path, "a") as log:
        log.write(f"\n$ {shlex.join(cmd)}\n")
    stdin = open(stdin_file, "rb") if stdin_file else subprocess.DEVNULL
    stdout = open(stdout_file, "wb") if stdout_file else subprocess.DEVNULL
    try:
        with open(log_path, "ab") as log:
            try:
                # Own session: a terminal Ctrl-C reaches only reconwatch, which
                # then stops the tool cleanly through STOP.
                proc = subprocess.Popen(cmd, stdin=stdin, stdout=stdout,
                                        stderr=subprocess.DEVNULL if quiet else log,
                                        env={**os.environ, **env} if env else None,
                                        start_new_session=True)
            except OSError as exc:
                log.write(f"failed to start: {exc}\n".encode())
                return RunResult(-1, time.monotonic() - start)
            next_beat = heartbeat
            while True:
                try:
                    return RunResult(proc.wait(timeout=0.5), time.monotonic() - start)
                except subprocess.TimeoutExpired:
                    pass
                elapsed = time.monotonic() - start
                if STOP.is_set():
                    _stop(proc)
                    return RunResult(-1, elapsed, interrupted=True)
                if timeout and elapsed > timeout:
                    _stop(proc)
                    return RunResult(-1, elapsed, timed_out=True)
                if elapsed >= next_beat:
                    next_beat += heartbeat
                    say(f"      ... {Path(cmd[0]).name} still running "
                        f"({int(elapsed) // 60}m {int(elapsed) % 60:02d}s, Ctrl-C to stop and report)")
    finally:
        for fh in (stdin, stdout):
            if hasattr(fh, "close"):
                fh.close()
