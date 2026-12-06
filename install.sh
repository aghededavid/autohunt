#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# AutoHunt — One-shot installer for Kali Linux
# Run as root: sudo bash install.sh
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

info()    { echo -e "${GREEN}[+]${NC} $*"; }
warn()    { echo -e "${YELLOW}[!]${NC} $*"; }
error()   { echo -e "${RED}[-]${NC} $*"; exit 1; }
step()    { echo -e "\n${GREEN}══${NC} $* ${GREEN}══${NC}"; }

# Must be run as root
[[ $EUID -eq 0 ]] || error "Please run as root: sudo bash install.sh"

step "System packages"
apt-get update -qq
apt-get install -y --no-install-recommends \
    python3.11 python3-pip python3-dev \
    git curl wget nmap nikto sqlmap wafw00f whatweb \
    dnsutils openvpn wireguard golang-go redis-server \
    libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf2.0-0 libcairo2
info "System packages installed"

step "Go environment"
export GOPATH=/root/go
export PATH=$PATH:/root/go/bin
grep -q 'GOPATH' /root/.bashrc || echo 'export GOPATH=/root/go; export PATH=$PATH:/root/go/bin' >> /root/.bashrc
info "Go path configured"

step "Go-based security tools"
install_go_tool() {
    local pkg=$1
    local bin=$2
    info "Installing $bin from $pkg..."
    go install "$pkg" || error "Failed to install $bin from $pkg"
}

while read -r bin pkg; do
    [[ -z "$bin" || "$bin" == \#* ]] && continue
    install_go_tool "$pkg" "$bin"
done < "$SCRIPT_DIR/go-tools.lock"

step "Nuclei templates"
nuclei -update-templates -silent 2>/dev/null && info "Templates updated" || warn "Nuclei template update failed (non-fatal)"

step "Python dependencies"
cd "$SCRIPT_DIR"
pip3 install --break-system-packages -r requirements.txt
info "Python packages installed"

step "Redis"
systemctl enable redis-server --now 2>/dev/null || service redis-server start 2>/dev/null || warn "Could not start Redis automatically"
redis-cli ping &>/dev/null && info "Redis running" || warn "Redis not responding — start manually: redis-server --daemonize yes"

step "Environment file"
if [[ ! -f .env ]]; then
    cp .env.example .env
    warn ".env file created from template — edit it and add your API keys:"
    echo "  nano .env"
else
    info ".env already exists"
fi

step "Configuration"
if [[ ! -f config.yaml ]]; then
    error "config.yaml not found — make sure you're in the autohunt directory"
fi
info "config.yaml found"

step "First run test (no VPN, no scan)"
python3 main.py --help && info "AutoHunt CLI working" || error "Python CLI failed"

echo ""
echo -e "${GREEN}════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  AutoHunt installed successfully!              ${NC}"
echo -e "${GREEN}════════════════════════════════════════════════${NC}"
echo ""
echo "  Next steps:"
echo "  1. Edit config.yaml — set your target domain and scope"
echo "  2. Edit .env — add SHODAN_API_KEY, GITHUB_TOKEN, SLACK_WEBHOOK"
echo "  3. Add your VPN config: /etc/openvpn/client.ovpn"
echo "  4. Start the Celery worker:"
echo "       python3 main.py worker"
echo "  5. In a second terminal, run a scan:"
echo "       python3 main.py run acme.com --no-vpn   # without VPN (testing)"
echo "       python3 main.py run acme.com             # with VPN (production)"
echo ""
echo "  Commands:"
echo "    python3 main.py run <target>       — full pipeline"
echo "    python3 main.py recon <target>     — recon only"
echo "    python3 main.py tasks <run_id>     — show manual tasks"
echo "    python3 main.py report <run_id>    — regenerate report"
echo "    python3 main.py status             — show all runs"
echo ""
