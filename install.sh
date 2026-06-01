#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# RAVEN Toolkit Installer
# ─────────────────────────────────────────────────────────────────────────────
# Usage: chmod +x install.sh && ./install.sh
# Supports: Linux (Debian/Ubuntu/Arch/Fedora), macOS
# ─────────────────────────────────────────────────────────────────────────────

set -euo pipefail

# ─── Colors ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

log()   { echo -e "${CYAN}[*]${NC} $*"; }
ok()    { echo -e "${GREEN}[✓]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[✗]${NC} $*"; }
title() { echo -e "\n${BOLD}${CYAN}$*${NC}\n"; }

RAVEN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_PREFIX="${HOME}/.local"
BIN_DIR="${INSTALL_PREFIX}/bin"

# ─── Banner ──────────────────────────────────────────────────────────────────
echo -e "${BOLD}${CYAN}"
cat << 'EOF'
 ██████╗  █████╗ ██╗   ██╗███████╗███╗   ██╗
 ██╔══██╗██╔══██╗██║   ██║██╔════╝████╗  ██║
 ██████╔╝███████║██║   ██║█████╗  ██╔██╗ ██║
 ██╔══██╗██╔══██║╚██╗ ██╔╝██╔══╝  ██║╚██╗██║
 ██║  ██║██║  ██║ ╚████╔╝ ███████╗██║ ╚████║
 ╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝╚═╝  ╚═══╝
EOF
echo -e "${NC}"
echo -e "${BOLD}RAVEN Toolkit Installer v1.0.0${NC}"
echo -e "${YELLOW}⚠  For authorized use only: CTF, security labs, and education${NC}\n"

# ─── OS Detection ─────────────────────────────────────────────────────────────
OS="$(uname -s)"
ARCH="$(uname -m)"
log "Detected: $OS / $ARCH"

# ─── Prerequisite Check ───────────────────────────────────────────────────────
title "Checking Prerequisites"

check_cmd() {
    if command -v "$1" &>/dev/null; then
        ok "$1 found: $(command -v "$1")"
        return 0
    else
        warn "$1 not found"
        return 1
    fi
}

PYTHON_OK=false
GO_OK=false
RUST_OK=false

check_cmd python3 && PYTHON_OK=true
check_cmd go && GO_OK=true
check_cmd cargo && RUST_OK=true

# ─── Python Dependencies ──────────────────────────────────────────────────────
title "Installing Python Dependencies"

if $PYTHON_OK; then
    log "Installing Python packages..."
    
    PACKAGES="rich requests"
    OPTIONAL_PACKAGES="pwntools pycryptodome gmpy2 sympy"
    
    pip3 install --quiet --user $PACKAGES 2>/dev/null && ok "Core Python packages installed" || {
        warn "pip3 failed, trying pip..."
        pip install --quiet --user $PACKAGES 2>/dev/null || error "Could not install Python packages"
    }
    
    log "Installing optional packages (may take a moment)..."
    for pkg in $OPTIONAL_PACKAGES; do
        pip3 install --quiet --user "$pkg" 2>/dev/null && ok "$pkg" || warn "$pkg (optional, skip)"
    done
else
    error "Python3 not found. Please install Python 3.9+"
    exit 1
fi

# ─── Go Builds ────────────────────────────────────────────────────────────────
title "Building Go Modules"

if $GO_OK; then
    GO_VERSION=$(go version | awk '{print $3}')
    log "Go version: $GO_VERSION"

    # Build recon module
    if [ -f "${RAVEN_DIR}/recon-go/main.go" ]; then
        log "Building recon module..."
        mkdir -p "${RAVEN_DIR}/recon-go/bin"
        (
            cd "${RAVEN_DIR}/recon-go"
            go build -ldflags="-s -w" -o bin/raven-recon . 2>/dev/null
        ) && ok "raven-recon built" || warn "recon-go build failed (Python fallback will be used)"
    fi

    # Build web module
    if [ -f "${RAVEN_DIR}/web-go/main.go" ]; then
        log "Building web module..."
        mkdir -p "${RAVEN_DIR}/web-go/bin"
        (
            cd "${RAVEN_DIR}/web-go"
            go build -ldflags="-s -w" -o bin/raven-web . 2>/dev/null
        ) && ok "raven-web built" || warn "web-go build failed (Python fallback will be used)"
    fi
else
    warn "Go not found — Go modules will use Python fallbacks"
    warn "Install Go from: https://go.dev/dl/"
fi

# ─── Rust Build ───────────────────────────────────────────────────────────────
title "Building Rust Module"

if $RUST_OK; then
    RUST_VERSION=$(rustc --version)
    log "Rust: $RUST_VERSION"

    if [ -f "${RAVEN_DIR}/forensic-rust/Cargo.toml" ]; then
        log "Building forensic-rust (this may take a minute)..."
        (
            cd "${RAVEN_DIR}/forensic-rust"
            cargo build --release --quiet 2>/dev/null
        ) && ok "raven-forensic built" || warn "Rust build failed (Python fallback will be used)"
    fi
else
    warn "Rust not found — forensic module will use Python fallback"
    warn "Install Rust from: https://rustup.rs/"
fi

# ─── Install raven CLI ────────────────────────────────────────────────────────
title "Installing raven CLI"

mkdir -p "$BIN_DIR"

RAVEN_SCRIPT="${BIN_DIR}/raven"
cat > "$RAVEN_SCRIPT" << EOF
#!/usr/bin/env bash
# RAVEN Toolkit launcher
exec python3 "${RAVEN_DIR}/cli/raven.py" "\$@"
EOF
chmod +x "$RAVEN_SCRIPT"
ok "Installed: ${RAVEN_SCRIPT}"

# Add to PATH if needed
SHELL_RC=""
case "$SHELL" in
    */bash) SHELL_RC="${HOME}/.bashrc" ;;
    */zsh)  SHELL_RC="${HOME}/.zshrc" ;;
    */fish) SHELL_RC="${HOME}/.config/fish/config.fish" ;;
esac

if [[ ":$PATH:" != *":${BIN_DIR}:"* ]]; then
    if [ -n "$SHELL_RC" ]; then
        echo "export PATH=\"${BIN_DIR}:\$PATH\"" >> "$SHELL_RC"
        warn "Added ${BIN_DIR} to PATH in ${SHELL_RC}"
        warn "Run: source ${SHELL_RC}  (or restart terminal)"
    fi
fi

# ─── Create Directories ───────────────────────────────────────────────────────
title "Creating Directory Structure"

for dir in reports logs wordlists configs work; do
    mkdir -p "${RAVEN_DIR}/$dir"
    ok "Created: ${RAVEN_DIR}/$dir"
done

# ─── Download Default Wordlists ───────────────────────────────────────────────
title "Setting Up Wordlists"

WORDLIST_DIR="${RAVEN_DIR}/wordlists"

# Create a built-in common.txt
cat > "${WORDLIST_DIR}/common.txt" << 'WORDLIST'
admin
login
dashboard
api
upload
backup
config
test
debug
flag
secret
private
internal
hidden
.git
.env
robots.txt
sitemap.xml
phpinfo.php
index.php
admin.php
wp-admin
wp-login.php
phpmyadmin
console
shell
WORDLIST
ok "Created wordlists/common.txt"

# Try to download SecLists (optional)
if command -v wget &>/dev/null && [ ! -f "${WORDLIST_DIR}/directory-list-2.3-small.txt" ]; then
    log "Attempting to download common CTF wordlist..."
    wget -q --timeout=10 \
        "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/directory-list-2.3-small.txt" \
        -O "${WORDLIST_DIR}/directory-list-small.txt" 2>/dev/null && \
        ok "Downloaded directory-list-small.txt" || \
        warn "Could not download SecLists (optional)"
fi

# ─── Verification ─────────────────────────────────────────────────────────────
title "Verification"

log "Running raven --version..."
python3 "${RAVEN_DIR}/cli/raven.py" --version --no-banner 2>/dev/null && ok "RAVEN CLI working" || error "CLI check failed"

echo ""
echo -e "${BOLD}${GREEN}═══════════════════════════════════════════${NC}"
echo -e "${BOLD}${GREEN}  RAVEN Toolkit installed successfully!${NC}"
echo -e "${BOLD}${GREEN}═══════════════════════════════════════════${NC}"
echo ""
echo -e "  ${CYAN}Quick start:${NC}"
echo -e "  ${BOLD}raven --help${NC}                    Show all commands"
echo -e "  ${BOLD}raven decode 'SGVsbG8='${NC}         Decode base64"
echo -e "  ${BOLD}raven classify challenge.txt${NC}     Classify CTF challenge"
echo -e "  ${BOLD}raven recon 10.10.10.10${NC}         Network recon"
echo -e "  ${BOLD}raven web http://target.lab${NC}      Web enumeration"
echo -e "  ${BOLD}raven dashboard${NC}                  Interactive dashboard"
echo ""
echo -e "  ${YELLOW}Documentation: ${RAVEN_DIR}/README.md${NC}"
echo ""
