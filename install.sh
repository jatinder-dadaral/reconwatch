#!/usr/bin/env bash
# Installs the `reconwatch` command and the external tools it drives. Only
# missing tools are touched, and nothing is put in your home directory.
#
#   ./install.sh               the command, packaged tools with apt, the rest built with Go
#   ./install.sh --prefix DIR  install under DIR (DIR/bin) instead of /usr/local
#   ./install.sh --no-apt      do not run apt; print the apt command instead
#   ./install.sh --command     only the `reconwatch` command
#   ./install.sh --uninstall   remove the command and the tools built here
#
# Tools come from apt where the distribution packages them (Kali packages
# most). The few that have no package are built with Go in a temporary folder
# and copied to DIR/bin. sudo is asked for only when apt runs or DIR is not
# writable. RECONWATCH_PREFIX sets the default DIR.
#
# The command is a small launcher that runs the code in this folder, so
# `git pull` updates it. Runs are saved in this folder's data/ directory
# wherever you start them (set RECONWATCH_DATA to change that).
#
# Run `reconwatch --doctor` afterwards to see the result.
set -uo pipefail

APT=1 COMMAND_ONLY=0 UNINSTALL=0
PREFIX="${RECONWATCH_PREFIX:-/usr/local}"
while (($#)); do
  case "$1" in
    --apt) APT=1 ;;                       # the default now; kept so old instructions still work
    --no-apt) APT=0 ;;
    --prefix) PREFIX="${2:?--prefix needs a directory}"; shift ;;
    --prefix=*) PREFIX="${1#--prefix=}" ;;
    --command) COMMAND_ONLY=1 ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
  shift
done
case "$PREFIX" in /*) ;; *) echo "--prefix must be an absolute path" >&2; exit 2 ;; esac
PREFIX="${PREFIX%/}"

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
BIN="$PREFIX/bin"
LAUNCHER="$BIN/reconwatch"
MANIFEST="$PREFIX/share/reconwatch/tools"      # the tools this script built, for --uninstall
MARK="# added by reconwatch install.sh"

# Earlier versions installed into the home directory.
OLD_LAUNCHER="$HOME/.local/bin/reconwatch"
OLD_FISH="${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d/reconwatch.fish"

# Tools are looked for on the system PATH and in $BIN only, so a copy left in
# ~/go/bin by an earlier version does not count as installed.
SEARCH="$BIN"
IFS=: read -ra _dirs <<< "$PATH"
for d in "${_dirs[@]}"; do
  [[ -n "$d" && "$d" != "$HOME" && "$d" != "$HOME"/* && "$d" != "$BIN" ]] && SEARCH+=":$d"
done
have() { PATH="$SEARCH" command -v "$1" >/dev/null 2>&1; }

# Run a command as it is if DIR's nearest existing parent is writable, else with sudo.
as_owner() {
  local dir="$1"; shift
  while [[ ! -e "$dir" ]]; do dir="$(dirname "$dir")"; done
  if [[ -w "$dir" ]]; then "$@"; else sudo "$@"; fi
}

remove_old_home_install() {
  if [[ -f "$OLD_LAUNCHER" ]] && grep -q "$MARK" "$OLD_LAUNCHER"; then
    rm -f "$OLD_LAUNCHER" && echo "removed $OLD_LAUNCHER (from an earlier version)"
  fi
  for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
    [[ -f "$rc" ]] && grep -q "$MARK" "$rc" && sed -i "/$MARK/d" "$rc" && echo "removed the PATH line from $rc"
  done
  if [[ -f "$OLD_FISH" ]] && grep -q "$MARK" "$OLD_FISH"; then rm -f "$OLD_FISH" && echo "removed $OLD_FISH"; fi
  return 0
}

if ((UNINSTALL)); then
  if [[ -f "$LAUNCHER" ]] && grep -q "$MARK" "$LAUNCHER"; then
    as_owner "$BIN" rm -f "$LAUNCHER" && echo "removed $LAUNCHER"
  fi
  if [[ -f "$MANIFEST" ]]; then
    while IFS= read -r tool; do
      [[ "$tool" =~ ^[a-z0-9-]+$ && -f "$BIN/$tool" ]] || continue
      as_owner "$BIN" rm -f "$BIN/$tool" && echo "removed $BIN/$tool"
    done < "$MANIFEST"
    as_owner "$MANIFEST" rm -f "$MANIFEST"
    as_owner "$PREFIX/share" rmdir "$(dirname "$MANIFEST")" 2>/dev/null
  fi
  remove_old_home_install
  echo "Tools installed with apt were left in place."
  exit 0
fi

install_command() {
  if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    echo "reconwatch needs Python 3.10 or newer as python3" >&2
    return 1
  fi
  if [[ -e "$LAUNCHER" ]] && ! grep -q "$MARK" "$LAUNCHER" 2>/dev/null; then
    echo "$LAUNCHER exists and was not made by this script (a pipx install?); leaving it alone"
    return 0
  fi
  local tmp
  tmp="$(mktemp)" || return 1
  {
    echo '#!/usr/bin/env bash'
    echo "$MARK; runs the code in this folder:"
    printf 'REPO=%q\n' "$REPO"
    echo 'export RECONWATCH_DATA="${RECONWATCH_DATA:-$REPO/data}"'
    echo 'export PYTHONPATH="$REPO${PYTHONPATH:+:$PYTHONPATH}"'
    echo '# So cron, with its short PATH, finds the tools installed next to this file.'
    printf 'export PATH="$PATH":%q\n' "$BIN"
    echo 'exec python3 -m reconwatch "$@"'
  } > "$tmp"
  as_owner "$BIN" mkdir -p "$BIN" && as_owner "$BIN" install -m 755 "$tmp" "$LAUNCHER"
  local rc=$?
  rm -f "$tmp"
  ((rc)) && { echo "could not write $LAUNCHER" >&2; return 1; }
  echo "installed $LAUNCHER -> $REPO"
  remove_old_home_install
  case ":$PATH:" in
    *":$BIN:"*) ;;
    *) echo "$BIN is not on your PATH: add it, or start the command as $LAUNCHER" ;;
  esac
}

install_command || exit 1
((COMMAND_ONLY)) && exit 0

# command to look for | apt package | binary Go builds | Go module
# apt is used when the distribution has the package; otherwise Go, if a module is given.
TOOLS=(
  "whois|whois||"
  "nmap|nmap||"
  "massdns|massdns||"
  "whatweb|whatweb||"
  "arjun|arjun||"
  "chromium|chromium||"
  "amass|amass||"
  "trufflehog|trufflehog||"
  "gitleaks|gitleaks||"
  "subfinder|subfinder|subfinder|github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  "dnsx|dnsx|dnsx|github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
  "httpx-toolkit|httpx-toolkit|httpx|github.com/projectdiscovery/httpx/cmd/httpx@latest"
  "katana|katana|katana|github.com/projectdiscovery/katana/cmd/katana@latest"
  "nuclei|nuclei|nuclei|github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  "naabu|naabu|naabu|github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
  "ffuf|ffuf|ffuf|github.com/ffuf/ffuf/v2@latest"
  "assetfinder|assetfinder|assetfinder|github.com/tomnomnom/assetfinder@latest"
  # No usable package: Kali's getallurls is gau 1.x under another name.
  "gau||gau|github.com/lc/gau/v2/cmd/gau@latest"
  "alterx||alterx|github.com/projectdiscovery/alterx/cmd/alterx@latest"
  "puredns||puredns|github.com/d3mondev/puredns/v2@latest"
  "tlsx||tlsx|github.com/projectdiscovery/tlsx/cmd/tlsx@latest"
)

HAVE_APT=0
command -v apt-get >/dev/null 2>&1 && command -v apt-cache >/dev/null 2>&1 && HAVE_APT=1
apt_has() {
  ((HAVE_APT)) || return 1
  local cand
  cand="$(apt-cache policy "$1" 2>/dev/null | sed -n 's/^ *Candidate: //p')"
  [[ -n "$cand" && "$cand" != "(none)" ]]
}

apt_pkgs=() go_tools=() unavailable=()
for row in "${TOOLS[@]}"; do
  IFS='|' read -r cmd pkg gobin module <<< "$row"
  have "$cmd" && continue
  [[ -n "$gobin" && -x "$BIN/$gobin" ]] && continue
  if [[ -n "$pkg" ]] && apt_has "$pkg"; then apt_pkgs+=("$pkg")
  elif [[ -n "$module" ]]; then go_tools+=("$gobin|$module")
  else unavailable+=("$cmd")
  fi
done
# Go is only needed when something has to be built.
if ((${#go_tools[@]})) && ! have go && apt_has golang-go; then apt_pkgs+=(golang-go); fi

if ((${#apt_pkgs[@]})); then
  if ((APT)); then
    echo "apt install ${apt_pkgs[*]}"
    sudo apt-get update && sudo apt-get install -y "${apt_pkgs[@]}" || echo "  apt did not finish; see above"
  else
    echo "Missing packaged tools. Install them with:"
    echo "  sudo apt install ${apt_pkgs[*]}"
  fi
fi

if ((${#go_tools[@]})); then
  if have go; then
    # Build outside the home directory: module cache, build cache and binaries
    # all live in one temporary folder that is deleted afterwards.
    WORK="$(mktemp -d)" || exit 1
    trap 'rm -rf "$WORK"' EXIT
    built=()
    for entry in "${go_tools[@]}"; do
      IFS='|' read -r gobin module <<< "$entry"
      echo "go install $module"
      goenv=(env "PATH=$SEARCH" "GOBIN=$WORK/bin" "GOPATH=$WORK/gopath" "GOCACHE=$WORK/cache" GOFLAGS=-modcacherw)
      # naabu links against libpcap; without its headers it still builds, and
      # works, as a pure-Go connect scanner.
      if "${goenv[@]}" go install "$module" || "${goenv[@]}" CGO_ENABLED=0 go install "$module"; then
        as_owner "$BIN" install -m 755 "$WORK/bin/$gobin" "$BIN/$gobin" && built+=("$gobin") && echo "  installed $BIN/$gobin"
      else
        echo "  failed to build $gobin"
      fi
    done
    if ((${#built[@]})); then
      as_owner "$MANIFEST" mkdir -p "$(dirname "$MANIFEST")"
      { [[ -f "$MANIFEST" ]] && cat "$MANIFEST"; printf '%s\n' "${built[@]}"; } | sort -u > "$WORK/manifest"
      as_owner "$MANIFEST" install -m 644 "$WORK/manifest" "$MANIFEST"
    fi
  else
    names=(); for entry in "${go_tools[@]}"; do names+=("${entry%%|*}"); done
    echo "Not packaged, and Go is not installed to build them: ${names[*]}"
    echo "  install Go (sudo apt install golang-go) and run ./install.sh again"
  fi
fi

((${#unavailable[@]})) && echo "No package found for: ${unavailable[*]} (their stages are skipped)"

echo
echo "Done. Check with:  reconwatch --doctor"
