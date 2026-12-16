#!/usr/bin/env bash
# Installs the `reconwatch` command and the external tools it drives. Only
# missing tools are touched.
#
#   ./install.sh              the command, plus Go tools into your home directory (no sudo)
#   ./install.sh --apt        also install the packaged tools with sudo apt
#   ./install.sh --command    only the `reconwatch` command
#   ./install.sh --uninstall  remove the command and the PATH lines added here
#
# The command is a small launcher in ~/.local/bin that runs the code in this
# folder, so `git pull` updates it. Runs are saved in this folder's data/
# directory wherever you start them (set RECONWATCH_DATA to change that).
#
# Run `reconwatch --doctor` afterwards to see the result.
set -uo pipefail

APT=0 COMMAND_ONLY=0 UNINSTALL=0
for arg in "$@"; do
  case "$arg" in
    --apt) APT=1 ;;
    --command) COMMAND_ONLY=1 ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown option: $arg (see --help)" >&2; exit 2 ;;
  esac
done

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
BIN="$HOME/.local/bin"
LAUNCHER="$BIN/reconwatch"
MARK="# added by reconwatch install.sh"
FISH_CONF="${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d/reconwatch.fish"
ORIG_PATH="$PATH"
export PATH="$PATH:$HOME/go/bin:$BIN"

on_path() { case ":$ORIG_PATH:" in *":$1:"*) return 0 ;; esac; return 1; }

if ((UNINSTALL)); then
  if [[ -f "$LAUNCHER" ]] && grep -q "$MARK" "$LAUNCHER"; then rm -f "$LAUNCHER" && echo "removed $LAUNCHER"; fi
  for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
    [[ -f "$rc" ]] && grep -q "$MARK" "$rc" && sed -i "/$MARK/d" "$rc" && echo "cleaned $rc"
  done
  [[ -f "$FISH_CONF" ]] && grep -q "$MARK" "$FISH_CONF" && rm -f "$FISH_CONF" && echo "removed $FISH_CONF"
  exit 0
fi

install_command() {
  if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    echo "reconwatch needs Python 3.10 or newer as python3" >&2
    return 1
  fi
  if [[ -e "$LAUNCHER" ]] && ! grep -q "$MARK" "$LAUNCHER" 2>/dev/null; then
    echo "$LAUNCHER exists and was not made by this script (a pipx install?); leaving it alone"
  else
    mkdir -p "$BIN"
    {
      echo '#!/usr/bin/env bash'
      echo "$MARK; runs the code in this folder:"
      printf 'REPO=%q\n' "$REPO"
      echo 'export RECONWATCH_DATA="${RECONWATCH_DATA:-$REPO/data}"'
      echo 'export PYTHONPATH="$REPO${PYTHONPATH:+:$PYTHONPATH}"'
      echo '# So cron, with its short PATH, finds the Go tools too.'
      echo 'export PATH="$PATH:$HOME/go/bin:$HOME/.local/bin"'
      echo 'exec python3 -m reconwatch "$@"'
    } > "$LAUNCHER"
    chmod +x "$LAUNCHER"
    echo "installed $LAUNCHER -> $REPO"
  fi

  # ~/.local/bin for the command, ~/go/bin for the Go tools.
  local missing=()
  on_path "$BIN" || missing+=("$BIN")
  on_path "$HOME/go/bin" || missing+=("$HOME/go/bin")
  ((${#missing[@]})) || return 0
  local line="export PATH=\"\$PATH:\$HOME/.local/bin:\$HOME/go/bin\"  $MARK"
  for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
    [[ -f "$rc" || "$rc" == "$HOME/.bashrc" ]] || continue
    grep -q "$MARK" "$rc" 2>/dev/null || { echo "$line" >> "$rc"; echo "added PATH line to $rc"; }
  done
  if command -v fish >/dev/null 2>&1 || [[ -d "$(dirname "$FISH_CONF")" ]]; then
    mkdir -p "$(dirname "$FISH_CONF")"
    {
      echo "$MARK"
      echo 'for d in $HOME/.local/bin $HOME/go/bin'
      echo '    contains $d $PATH; or set -gx PATH $PATH $d'
      echo 'end'
    } > "$FISH_CONF"
    echo "added $FISH_CONF"
  fi
  echo "Open a new terminal (or run: export PATH=\"\$PATH:$BIN:$HOME/go/bin\") to use 'reconwatch'."
}

install_command || exit 1
((COMMAND_ONLY)) && exit 0

have() { command -v "$1" >/dev/null 2>&1; }

# tool name -> apt package (Kali / Debian)
declare -A APT_PKG=(
  [amass]=amass [subfinder]=subfinder [dnsx]=dnsx [httpx-toolkit]=httpx-toolkit [nmap]=nmap
  [ffuf]=ffuf [whatweb]=whatweb [katana]=katana [nuclei]=nuclei [whois]=whois [massdns]=massdns
  [arjun]=arjun [chromium]=chromium
)
# tool name -> go module
declare -A GO_PKG=(
  [assetfinder]=github.com/tomnomnom/assetfinder@latest
  [gau]=github.com/lc/gau/v2/cmd/gau@latest
  [alterx]=github.com/projectdiscovery/alterx/cmd/alterx@latest
  [puredns]=github.com/d3mondev/puredns/v2@latest
  [tlsx]=github.com/projectdiscovery/tlsx/cmd/tlsx@latest
  [naabu]=github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
)

missing_apt=()
for tool in "${!APT_PKG[@]}"; do
  have "$tool" || missing_apt+=("${APT_PKG[$tool]}")
done
if ((${#missing_apt[@]})); then
  if ((APT)); then
    sudo apt update && sudo apt install -y "${missing_apt[@]}"
  else
    echo "Missing packaged tools. Install them with:"
    echo "  sudo apt install ${missing_apt[*]}"
    echo "or re-run:  ./install.sh --apt"
  fi
fi

for tool in "${!GO_PKG[@]}"; do
  have "$tool" && continue
  if have go; then
    echo "go install ${GO_PKG[$tool]}"
    # naabu links against libpcap; without its headers it still builds, and
    # works, as a pure-Go connect scanner.
    go install "${GO_PKG[$tool]}" || CGO_ENABLED=0 go install "${GO_PKG[$tool]}" || echo "  failed to install $tool"
  else
    echo "$tool is missing and Go is not installed (sudo apt install golang-go)"
  fi
done

echo
echo "Done. Check with:  reconwatch --doctor"
