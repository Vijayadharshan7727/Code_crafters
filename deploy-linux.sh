#!/usr/bin/env bash
# ==============================================================================
# 🚀 1-Click Linux Deployment & Hosting Script for CIS Audit Agent
# Supports Ubuntu, Debian, RHEL, CentOS, Rocky, AlmaLinux, Arch
# ==============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_ROOT"

echo -e "${BLUE}================================================================${NC}"
echo -e "${GREEN}   🛡️  CIS Audit Agent - Linux Hosting & Deployment Engine     ${NC}"
echo -e "${BLUE}================================================================${NC}"

# Check for root / sudo
if [ "$EUID" -ne 0 ]; then
    echo -e "${YELLOW}[!] Warning: Not running as root. Some system tasks might prompt for sudo.${NC}"
fi

MODE="${1:-docker}" # Default mode: docker or native

echo -e "[*] Selected Hosting Mode: ${GREEN}${MODE}${NC}"

# 1. Generate SSH Keys
echo -e "\n[*] Step 1: Generating dedicated audit SSH keys..."
bash "$SCRIPT_DIR/generate-keys.sh"

if [ "$MODE" = "docker" ]; then
    # Docker Compose Deployment
    echo -e "\n[*] Step 2: Checking Docker & Docker Compose..."
    if ! command -v docker &> /dev/null; then
        echo -e "${RED}[-] Docker is not installed. Please install Docker before continuing.${NC}"
        exit 1
    fi

    echo -e "\n[*] Step 3: Building and starting multi-target Linux containers..."
    docker compose down 2>/dev/null || true
    docker compose build
    docker compose up -d

    echo -e "\n${GREEN}[✓] Docker Stack Deployed Successfully!${NC}"
    echo -e "----------------------------------------------------------------"
    echo -e " Web Dashboard URL:        ${BLUE}http://localhost:8080${NC}"
    echo -e " Misconfigured SSH Host:   ${YELLOW}ssh -p 2222 root@localhost (pass: toor)${NC}"
    echo -e " Hardened/Clean SSH Host:  ${GREEN}ssh -p 2223 root@localhost${NC}"
    echo -e " Broken Alpine Host:       ${RED}ssh -p 2224 root@localhost${NC}"
    echo -e "----------------------------------------------------------------"
    echo -e "To view live logs: ${BLUE}docker compose logs -f cis-agent-web${NC}"
    echo -e "To stop containers: ${BLUE}docker compose down${NC}"

elif [ "$MODE" = "native" ]; then
    # Native Linux Systemd Deployment
    echo -e "\n[*] Step 2: Setting up Native Python Environment & Systemd..."
    
    INSTALL_DIR="/opt/cis-audit-agent"
    echo -e "[*] Installing to $INSTALL_DIR..."
    mkdir -p "$INSTALL_DIR"
    cp -r "$PROJECT_ROOT"/* "$INSTALL_DIR/"

    # Install Python Requirements
    if command -v pip3 &> /dev/null; then
        pip3 install -r "$INSTALL_DIR/requirements.txt"
    elif command -v pip &> /dev/null; then
        pip install -r "$INSTALL_DIR/requirements.txt"
    fi

    # Install Systemd Service
    if [ -d "/etc/systemd/system" ]; then
        echo -e "[*] Installing systemd service unit..."
        cp "$PROJECT_ROOT/systemd/cis-audit.service" /etc/systemd/system/
        systemctl daemon-reload
        systemctl enable cis-audit.service
        systemctl restart cis-audit.service
        echo -e "${GREEN}[✓] Systemd service 'cis-audit.service' started and enabled!${NC}"
    fi

    # Configure Nginx if present
    if command -v nginx &> /dev/null && [ -d "/etc/nginx/sites-available" ]; then
        echo -e "[*] Configuring Nginx reverse proxy..."
        cp "$PROJECT_ROOT/nginx/cis-audit.conf" /etc/nginx/sites-available/cis-audit
        ln -sf /etc/nginx/sites-available/cis-audit /etc/nginx/sites-enabled/
        nginx -t && systemctl reload nginx || echo "[!] Nginx reload warning"
        echo -e "${GREEN}[✓] Nginx proxy configured on port 80!${NC}"
    fi

    echo -e "\n${GREEN}[✓] Native Linux Hosting Service Ready!${NC}"
    echo -e " Web Dashboard: ${BLUE}http://localhost:8080${NC} (or http://localhost if Nginx enabled)"
    echo -e " Service Status: ${BLUE}systemctl status cis-audit.service${NC}"
else
    echo -e "${RED}[-] Unknown mode: $MODE. Use 'docker' or 'native'.${NC}"
    exit 1
fi
