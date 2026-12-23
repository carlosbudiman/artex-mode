#!/usr/bin/env bash
# Installs the recon toolchain on macOS (Homebrew) or Linux (apt + Go). Idempotent.
set -u
OS="$(uname -s)"
export PATH="$PATH:$HOME/go/bin:/usr/local/go/bin:/opt/homebrew/bin"
GO_TOOLS=(
  github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
  github.com/projectdiscovery/dnsx/cmd/dnsx@latest
  github.com/projectdiscovery/httpx/cmd/httpx@latest
  github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
  github.com/projectdiscovery/katana/cmd/katana@latest
  github.com/projectdiscovery/alterx/cmd/alterx@latest
  github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
  github.com/projectdiscovery/chaos-client/cmd/chaos@latest
  github.com/lc/gau/v2/cmd/gau@latest
  github.com/tomnomnom/waybackurls@latest
  github.com/sensepost/gowitness@latest
  github.com/d3mondev/puredns/v2@latest
  github.com/owasp-amass/amass/v4/...@master
)
have() { command -v "$1" >/dev/null 2>&1; }

if [ "$OS" = "Darwin" ]; then
  have brew || { echo "install Homebrew first: https://brew.sh"; exit 1; }
  for f in go subfinder dnsx httpx naabu katana nuclei gau amass massdns; do
    have "$f" || brew install "$f"
  done
  for m in github.com/sensepost/gowitness@latest github.com/projectdiscovery/alterx/cmd/alterx@latest \
           github.com/d3mondev/puredns/v2@latest github.com/tomnomnom/waybackurls@latest \
           github.com/projectdiscovery/chaos-client/cmd/chaos@latest; do
    go install "$m"
  done
  [ -d "/Applications/Google Chrome.app" ] || echo "NOTE: gowitness needs Chrome: brew install --cask google-chrome"
else
  if have apt-get; then
    sudo apt-get update -y
    sudo apt-get install -y build-essential libpcap-dev git curl jq sqlite3 chromium-browser 2>/dev/null || \
    sudo apt-get install -y build-essential libpcap-dev git curl jq sqlite3 chromium 2>/dev/null || true
  fi
  if ! have go; then
    GOV="1.22.5"; ARCH="$(uname -m)"; case "$ARCH" in x86_64) GA=amd64;; aarch64|arm64) GA=arm64;; *) GA=amd64;; esac
    curl -fsSL "https://go.dev/dl/go${GOV}.linux-${GA}.tar.gz" -o /tmp/go.tgz && sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf /tmp/go.tgz
    export PATH="$PATH:/usr/local/go/bin"
    grep -q '/usr/local/go/bin' "$HOME/.profile" 2>/dev/null || echo 'export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin"' >> "$HOME/.profile"
  fi
  for m in "${GO_TOOLS[@]}"; do go install "$m" || echo "FAILED: $m"; done
  if ! have massdns; then
    tmp="$(mktemp -d)"; git clone --depth 1 https://github.com/blechschmidt/massdns "$tmp/massdns" && make -C "$tmp/massdns" && sudo cp "$tmp/massdns/bin/massdns" /usr/local/bin/
  fi
  # naabu SYN scan needs raw sockets; allow without sudo:
  have setcap && have naabu && sudo setcap cap_net_raw,cap_net_admin+eip "$(command -v naabu)" 2>/dev/null || true
fi
# python tools (bbot needs a Python with prebuilt wheels for its native deps: 3.12 is safe)
if ! have pipx; then
  if [ "$OS" = "Darwin" ]; then brew install pipx; else sudo apt-get install -y pipx 2>/dev/null || python3 -m pip install --user pipx; fi
fi
pipx ensurepath >/dev/null 2>&1 || true
export PATH="$PATH:$HOME/.local/bin"
PY312="$(command -v python3.12 || echo /opt/homebrew/opt/python@3.12/bin/python3.12)"
[ -x "$PY312" ] || { [ "$OS" = "Darwin" ] && brew install python@3.12 && PY312=/opt/homebrew/opt/python@3.12/bin/python3.12; }
[ -x "$PY312" ] || { have apt-get && sudo apt-get install -y python3.12 python3.12-venv 2>/dev/null; PY312="$(command -v python3.12 || echo python3)"; }
if [ "$OS" = "Darwin" ]; then
  brew list openssl@3 >/dev/null 2>&1 || brew install openssl@3
  have cargo || brew install rust
  export OPENSSL_DIR="$(brew --prefix openssl@3)" PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig"
else
  have apt-get && sudo apt-get install -y libssl-dev pkg-config cargo 2>/dev/null || true
fi
have bbot        || pipx install bbot --python "$PY312"
echo "NOTE: run once by hand (needs sudo for bbot's core deps):  bbot --install-all-deps -y"
have waymore     || pipx install waymore
have xnLinkFinder|| pipx install xnLinkFinder
have arjun       || pipx install arjun
have mitmdump    || { [ "$OS" = "Darwin" ] && brew install mitmproxy || pipx install mitmproxy; }
have jsluice     || go install github.com/BishopFox/jsluice/cmd/jsluice@latest
have getJS       || go install github.com/003random/getJS/v2@latest
# resolvers + wordlist (optional, used by brute/permute)
mkdir -p "$(dirname "$0")/wordlists"
[ -f "$(dirname "$0")/wordlists/resolvers.txt" ] || curl -fsSL https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt -o "$(dirname "$0")/wordlists/resolvers.txt" || true
[ -f "$(dirname "$0")/wordlists/subdomains-top1million-20000.txt" ] || curl -fsSL https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-20000.txt -o "$(dirname "$0")/wordlists/subdomains-top1million-20000.txt" || true
have nuclei && nuclei -update-templates -silent >/dev/null 2>&1 || true
echo; python3 "$(dirname "$0")/recon.py" tools
