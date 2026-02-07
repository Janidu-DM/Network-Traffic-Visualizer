# main.py
import sys
import os
from PyQt5 import QtWidgets
from controller import NetworkController

if __name__ == "__main__":
    # 1. Sudo Check
    if os.geteuid() != 0:
        print("CRITICAL ERROR: Packet capturing requires root privileges.")
        print("Please run: sudo python3 main.py")
        sys.exit(1)

    # 2. Start App
    app = QtWidgets.QApplication(sys.argv)
    
    # 3. Load Controller
    window = NetworkController()
    window.show()

    sys.exit(app.exec_())