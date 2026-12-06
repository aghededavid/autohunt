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
run_as_app_user() {
    if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
        runuser -u "$SUDO_USER" -- "$@"
    else
        "$@"
    fi
}

# Must be run as root
[[ $EUID -eq 0 ]] || error "Please run as root: sudo bash install.sh"

step "System packages"
apt-get update -qq
apt-get install -y --no-install-recommends \
    python3 python3-pip python3-dev python3-venv \
    git curl wget nmap nikto sqlmap wafw00f whatweb \
    dnsutils openvpn wireguard-tools golang-go redis-server \
    libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 libcairo2
info "System packages installed"

step "Go environment"
export GOPATH=/root/go
export PATH=$PATH:/root/go/bin
grep -q 'GOPATH' /root/.bashrc || echo 'export GOPATH=/root/go; export PATH=$PATH:/root/go/bin' >> /root/.bashrc
info "Go path configured"

step "Go-based security tools"
bash "$SCRIPT_DIR/install-go-tools.sh" "$SCRIPT_DIR/go-tools.lock" \
    || error "Failed to install one or more Go-based tools"

step "Nuclei templates"
nuclei -update-templates -silent 2>/dev/null && info "Templates updated" || warn "Nuclei template update failed (non-fatal)"

step "Python dependencies"
cd "$SCRIPT_DIR"
PYTHON_ENV="$SCRIPT_DIR/.venv"
if [[ ! -x "$PYTHON_ENV/bin/python" ]]; then
    run_as_app_user python3 -m venv "$PYTHON_ENV"
fi
run_as_app_user "$PYTHON_ENV/bin/python" -m pip install -r requirements.txt
info "Python packages installed"

step "Redis"
systemctl enable redis-server --now 2>/dev/null || service redis-server start 2>/dev/null || warn "Could not start Redis automatically"
redis-cli ping &>/dev/null && info "Redis running" || warn "Redis not responding — start manually: redis-server --daemonize yes"

step "Environment file"
if [[ ! -f .env ]]; then
    run_as_app_user cp .env.example .env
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
run_as_app_user "$PYTHON_ENV/bin/python" main.py --help \
    && info "AutoHunt CLI working" || error "Python CLI failed"

echo ""
echo -e "${GREEN}════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  AutoHunt installed successfully!              ${NC}"
echo -e "${GREEN}════════════════════════════════════════════════${NC}"
echo ""
echo "  Next steps:"
echo "  0. Activate the virtual environment: source .venv/bin/activate"
echo "  1. Edit config.yaml — set your target domain and scope"
echo "  2. Edit .env — add SHODAN_API_KEY, GITHUB_TOKEN, SLACK_WEBHOOK"
echo "  3. Add your VPN config: /etc/openvpn/client.ovpn"
echo "  4. Start the Celery worker:"
echo "       .venv/bin/python main.py worker"
echo "  5. In a second terminal, run a scan:"
echo "       .venv/bin/python main.py run acme.com --no-vpn   # without VPN (testing)"
echo "       .venv/bin/python main.py run acme.com             # with VPN (production)"
echo ""
echo "  Commands:"
echo "    .venv/bin/python main.py run <target>       — full pipeline"
echo "    .venv/bin/python main.py recon <target>      — recon only"
echo "    .venv/bin/python main.py tasks <run_id>      — show manual tasks"
echo "    .venv/bin/python main.py report <run_id>     — regenerate report"
echo "    .venv/bin/python main.py status              — show all runs"
echo ""
