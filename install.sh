#!/bin/bash
#
# NetWebScan Installation Script
# Automated installation for Debian/Ubuntu/Kali Linux
#

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}"
echo "╔═══════════════════════════════════════════════════════════╗"
echo "║           NetWebScan Installation Script                 ║"
echo "║                  Version 1.0.0                            ║"
echo "╚═══════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Check if running as root
if [[ $EUID -ne 0 ]]; then
   echo -e "${RED}[✗] This script must be run as root (use sudo)${NC}"
   exit 1
fi

echo -e "${BLUE}[*]${NC} Updating package lists..."
apt update -qq

# Install Nmap
if ! command -v nmap &> /dev/null; then
    echo -e "${BLUE}[*]${NC} Installing Nmap..."
    apt install -y nmap
    echo -e "${GREEN}[✓]${NC} Nmap installed"
else
    echo -e "${GREEN}[✓]${NC} Nmap already installed"
fi

# Install OWASP ZAP
if ! command -v zaproxy &> /dev/null; then
    echo -e "${BLUE}[*]${NC} Installing OWASP ZAP..."
    apt install -y zaproxy
    echo -e "${GREEN}[✓]${NC} OWASP ZAP installed"
else
    echo -e "${GREEN}[✓]${NC} OWASP ZAP already installed"
fi

# Install Python3 and pip
if ! command -v python3 &> /dev/null; then
    echo -e "${BLUE}[*]${NC} Installing Python3..."
    apt install -y python3 python3-pip
    echo -e "${GREEN}[✓]${NC} Python3 installed"
else
    echo -e "${GREEN}[✓]${NC} Python3 already installed"
fi

# Install Python dependencies
echo -e "${BLUE}[*]${NC} Installing Python dependencies..."
pip3 install -r requirements.txt --quiet --break-system-packages

if [ $? -eq 0 ]; then
    echo -e "${GREEN}[✓]${NC} Python dependencies installed"
else
    echo -e "${RED}[✗]${NC} Failed to install Python dependencies"
    exit 1
fi

# Make script executable
echo -e "${BLUE}[*]${NC} Setting executable permissions..."
chmod +x netwebscan.py
echo -e "${GREEN}[✓]${NC} Script is now executable"

# Create symbolic link
echo -e "${BLUE}[*]${NC} Creating symbolic link..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Remove existing symlink if it exists
if [ -L /usr/local/bin/netwebscan ]; then
    rm /usr/local/bin/netwebscan
fi

ln -s "$SCRIPT_DIR/netwebscan.py" /usr/local/bin/netwebscan
echo -e "${GREEN}[✓]${NC} Symbolic link created: /usr/local/bin/netwebscan"

# Create output directory
OUTPUT_DIR="$HOME/scan_results"
mkdir -p "$OUTPUT_DIR"
echo -e "${GREEN}[✓]${NC} Output directory created: $OUTPUT_DIR"

# Test installation
echo -e "${BLUE}[*]${NC} Testing installation..."
if netwebscan --version &> /dev/null; then
    echo -e "${GREEN}[✓]${NC} Installation test passed"
else
    echo -e "${YELLOW}[!]${NC} Installation test failed, but core components are installed"
fi

# Final instructions
echo ""
echo -e "${GREEN}╔═══════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║              Installation Completed!                      ║${NC}"
echo -e "${GREEN}╚═══════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${BLUE}[*]${NC} To start using NetWebScan:"
echo ""
echo "  1. Start OWASP ZAP daemon (in a separate terminal):"
echo "     zaproxy -daemon -config api.key=netwebscan-api-key -port 8080"
echo ""
echo "  2. Run a scan:"
echo "     sudo netwebscan scanme.nmap.org"
echo ""
echo "  3. View help:"
echo "     netwebscan --help"
echo ""
echo -e "${BLUE}[*]${NC} Results will be saved to: $OUTPUT_DIR"
echo ""
echo -e "${YELLOW}[!]${NC} Remember: Only scan systems you own or have permission to test!"
echo ""
