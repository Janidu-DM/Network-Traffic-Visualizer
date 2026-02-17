# Network Traffic Visualizer - Setup Guide

## ⚠️ CRITICAL CHANGE
**WE ARE NO LONGER USING `sudo` TO RUN THE APP.**
Running with `sudo` (Root) causes the browser and external links to crash. We have switched to a "User Mode" setup.

---

## 1. First Time Setup (Do This Once)
Before running the app, you must run the setup script. This grants Python the permission to capture packets without needing to be Administrator.

1. Open a terminal inside this project folder.
2. Run the following commands:

```bash
# Make the script executable
chmod +x setup_permissions.sh

# Run the setup script
./setup_permissions.sh
