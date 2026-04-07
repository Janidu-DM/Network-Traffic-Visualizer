# 🌐 Protocol Visualizer

A desktop-based educational tool designed to capture and visualize real-time network protocol message exchanges and state transitions (TCP, DHCP, DNS, ARP, ICMP).
### https://chamithriks.github.io/Research-Project_Web-Site/
## 📋 Prerequisites

- **Operating System:** Ubuntu / Debian Linux
- **Software:** Python 3

## 🚀 How to Setup

We include an automated installer that handles system dependencies, sets up an isolated Python environment, and configures the required network permissions

1. Open a terminal inside the project folder.
2. Make the installer script executable:

```bash
chmod +x install.sh
```

3. Run the installer:

```bash
./install.sh
```

Note: It will ask for your administrator password once to install system prerequisites like `tcpdump` and `libcap2-bin`.

## 🏃‍♂️ How to Run

You do not need to use the terminal to run the application after setup is complete.

1. Go to your computer's Desktop.
2. Find the newly created shortcut named `Protocol Visualizer`.
3. Double-click it to launch the app.

## 🛠️ Troubleshooting & Common Failures

### 1. Desktop Shortcut Won't Open (Ubuntu "Untrusted" Error)

**Problem:** The first time you double-click the shortcut on newer versions of Ubuntu, nothing happens, or you get an "Untrusted Application Launcher" warning.

**Fix:**

- Right-click the `Protocol_Visualizer.desktop` file on your Desktop.
- Select "Allow Launching" (or "Mark as Trusted").
- The icon will update to a network symbol, and you can now double-click it normally.

### 2. The App Opens, but No Packets are Captured

**Problem:** The network capture permissions (`setcap`) failed to apply during installation.

**Fix:**

- Delete the generated virtual environment and run the installer again so it can cleanly re-apply the permissions.

```bash
rm -rf venv
./install.sh
```

### 3. Waiting for Traffic?

If you are staring at a blank screen and waiting for specific packets to appear, you can force your computer to generate traffic. See the included `Traffic_Generation_CLI.md` guide for simple terminal commands to trigger ICMP, ARP, DNS, DHCP, and TCP traffic.
