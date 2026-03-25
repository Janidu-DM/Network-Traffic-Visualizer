#!/bin/bash

# ====================================================
#  Protocol Visualizer - Automated Installer (Optimized)
# ====================================================

GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${GREEN}[*] Starting Protocol Visualizer Setup...${NC}"

# 1. Get the absolute path of the project folder
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
echo -e "[-] Project Directory: $PROJECT_DIR"

# 2. Install required system packages (The Performance Fix)
echo -e "\n[-] Installing system prerequisites and optimized libraries..."
sudo apt-get update -qq
# We are now installing the hardware-accelerated Linux versions of PyQt5 and Scapy,
# plus tcpdump to ensure C-level packet capture speeds.
sudo apt-get install -y python3-venv python3-pip libcap2-bin python3-pyqt5 python3-scapy tcpdump

# 3. Create a Virtual Environment (The Security Fix)
echo -e "\n[-] Setting up isolated Python environment..."
if [ ! -d "$PROJECT_DIR/venv" ]; then
    # The --system-site-packages flag allows the venv to use the fast libraries we just installed via apt
    python3 -m venv --system-site-packages "$PROJECT_DIR/venv"
fi

# 4. Verify/Install Python Libraries
echo -e "\n[-] Checking dependencies from requirements.txt..."
# Because of --system-site-packages, pip will see that PyQt5 and Scapy are already installed and skip them,
# but this ensures any other future libraries you add are caught.
"$PROJECT_DIR/venv/bin/pip" install -r "$PROJECT_DIR/requirements.txt"

# 5. Apply Linux Capabilities (Rootless Sniffing)
echo -e "\n[-] Applying network capture permissions..."
PYTHON_BIN=$(readlink -f "$PROJECT_DIR/venv/bin/python3")

sudo setcap cap_net_raw,cap_net_admin=eip "$PYTHON_BIN"

if getcap "$PYTHON_BIN" | grep -q "cap_net_raw"; then
    echo -e "${GREEN}[✔] Permissions applied successfully!${NC}"
else
    echo -e "${RED}[!] Error applying permissions.${NC}"
    exit 1
fi

# 6. Generate the Double-Clickable Desktop Shortcut
echo -e "\n[-] Creating desktop shortcut..."
DESKTOP_DIR=$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")
SHORTCUT_PATH="$DESKTOP_DIR/Protocol_Visualizer.desktop"

cat > "$SHORTCUT_PATH" << EOL
[Desktop Entry]
Version=1.0
Name=Protocol Visualizer
Comment=Educational Network Traffic Visualizer
Exec="$PYTHON_BIN" "$PROJECT_DIR/main.py"
Path=$PROJECT_DIR
Icon=network-wired
Terminal=false
Type=Application
Categories=Education;Network;
EOL

chmod +x "$SHORTCUT_PATH"

echo -e "\n${GREEN}[✔] INSTALLATION COMPLETE!${NC}"
echo -e "To run the app, go to your Desktop and double-click 'Protocol_Visualizer.desktop'."