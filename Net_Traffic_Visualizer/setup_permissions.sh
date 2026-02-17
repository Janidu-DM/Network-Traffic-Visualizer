#!/bin/bash

# ====================================================
#  NETWORK TOOL - PERMISSION SETUP SCRIPT
# ====================================================
#  Run this script ONCE to configure your Linux environment.
#  It allows Python to capture packets without using 'sudo'.
# ====================================================

GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${GREEN}[*] Starting Environment Setup...${NC}"

# 1. Install the tool needed to set permissions (libcap2-bin)
echo -e "[-] Checking for 'setcap' tool..."
if ! command -v setcap &> /dev/null; then
    echo -e "    'setcap' not found. Installing libcap2-bin..."
    sudo apt-get update -qq
    sudo apt-get install -y libcap2-bin
else
    echo -e "    'setcap' is already installed."
fi

# 2. Find the Real Python Path
# We use 'readlink' to find the actual executable, not just the shortcut.
PYTHON_PATH=$(readlink -f $(which python3))
echo -e "[-] Found Python interpreter at: $PYTHON_PATH"

# 3. Apply the 'Magic' Permissions
# cap_net_raw   = Sniff packets
# cap_net_admin = Reset interface (for DHCP)
echo -e "[-] Granting network capabilities..."
sudo setcap cap_net_raw,cap_net_admin=eip "$PYTHON_PATH"

# 4. Verify Success
if getcap "$PYTHON_PATH" | grep -q "cap_net_raw"; then
    echo -e "${GREEN}[✔] SUCCESS! Permissions applied.${NC}"
    echo -e "    You can now run the app as a normal user:"
    echo -e "    python3 main.py"
else
    echo -e "${RED}[!] ERROR: Failed to apply permissions.${NC}"
    exit 1
fi