#!/usr/bin/env bash
# Installs the external tools reconwatch drives. Only missing tools are touched.
#
#   ./install.sh          Go tools into your home directory (no sudo)
#   ./install.sh --apt    also install the packaged tools with sudo apt
#
# Run `python3 -m reconwatch --doctor` afterwards to see the result.
set -uo pipefail

APT=0
[[ "${1:-}" == "--apt" ]] && APT=1
export PATH="$PATH:$HOME/go/bin:$HOME/.local/bin"

have() { command -v "$1" >/dev/null 2>&1; }

# tool name -> apt package (Kali / Debian)
declare -A APT_PKG=(
  [amass]=amass [subfinder]=subfinder [dnsx]=dnsx [httpx-toolkit]=httpx-toolkit [nmap]=nmap
  [ffuf]=ffuf [whatweb]=whatweb [katana]=katana [nuclei]=nuclei [whois]=whois [massdns]=massdns
  [dnsgen]=dnsgen [chromium]=chromium
)
# tool name -> go module
declare -A GO_PKG=(
  [assetfinder]=github.com/tomnomnom/assetfinder@latest
  [gau]=github.com/lc/gau/v2/cmd/gau@latest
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
    go install "${GO_PKG[$tool]}" || echo "  failed to install $tool"
  else
    echo "$tool is missing and Go is not installed (sudo apt install golang-go)"
  fi
done

echo
echo "Done. Check with:  python3 -m reconwatch --doctor"
