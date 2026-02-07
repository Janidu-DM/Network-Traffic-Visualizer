# controller.py
import sys
import subprocess
import platform
import os
from PyQt5 import QtWidgets, QtCore, QtGui
from PyQt5.QtWidgets import QTableWidgetItem
from PyQt5.QtCore import QThread, pyqtSignal

# Import View and Model
from ui_FrontendUI import Ui_MainWindow
from Net_Traffic_Visualizer.backend import PacketSniffer
from scapy.all import sniff

# ---------------------------------------------------------
# WORKER THREAD (Scapy runs as ROOT here)
# ---------------------------------------------------------
class SnifferThread(QThread):
    packet_received = pyqtSignal(dict)

    def __init__(self, interface="enp0s3"):
        super().__init__()
        self.interface = interface
        self.sniffer = PacketSniffer()
        self.running = False

    def run(self):
        self.running = True
        while self.running:
            try:
                sniff(
                    iface=self.interface, 
                    prn=self.process_packet, 
                    store=0,
                    timeout=1 
                )
            except Exception as e:
                print(f"Sniffer Error: {e}")
                break

    def process_packet(self, packet):
        if not self.running: return
        data = self.sniffer.parse_packet(packet)
        if data:
            self.packet_received.emit(data)

    def stop(self):
        self.running = False
        self.quit()

# ---------------------------------------------------------
# MAIN CONTROLLER CLASS
# ---------------------------------------------------------
class NetworkController(QtWidgets.QMainWindow):
    def __init__(self):
        super().__init__()
        
        # 1. Setup UI
        self.ui = Ui_MainWindow()
        self.ui.setupUi(self)
        
        # Window Settings
        self.setMaximumSize(16777215, 16777215)
        self.setMinimumSize(800, 600)
        self.showMaximized()

        # FIX: Force Filters ON at startup so you see data immediately
        self.ui.checkBox_TCP.setChecked(True)
        self.ui.checkBox_UDP.setChecked(True)
        self.ui.checkBox_ICMP.setChecked(True)
        self.ui.checkBox_ARP.setChecked(True)
        self.ui.checkBox_DNS.setChecked(True)
        self.ui.checkBox_DHCP.setChecked(True)

        # 2. Data Storage
        self.all_packets = [] 
        
        # 3. Setup Sniffer Thread
        # CHANGE "enp0s3" to your interface name!
        self.thread = SnifferThread(interface="enp0s3")
        self.thread.packet_received.connect(self.on_packet_received)

        # 4. Connect Controls
        self.connect_signals()
        
        # 5. Intercept Links (Fixes the Browser Crash)
        self.intercept_links()

        # 6. Initialize State
        self.ui.pushButton_Start.setEnabled(True)
        self.ui.pushButton_Stop.setEnabled(False)

    def connect_signals(self):
        # Capture Controls
        self.ui.pushButton_Start.clicked.connect(self.start_capture)
        self.ui.pushButton_Stop.clicked.connect(self.stop_capture)
        self.ui.pushButton_Clear.clicked.connect(self.clear_table)

        # Traffic Generation
        self.ui.pushButton_PING.clicked.connect(self.generate_ping)
        #self.ui.pushButton_DNS.clicked.connect(self.generate_dns)
        self.ui.pushButton_CLI.clicked.connect(self.open_terminal)
        
        # Filters
        self.ui.checkBox_TCP.stateChanged.connect(self.apply_filters)
        self.ui.checkBox_UDP.stateChanged.connect(self.apply_filters)
        self.ui.checkBox_DNS.stateChanged.connect(self.apply_filters)
        self.ui.checkBox_ICMP.stateChanged.connect(self.apply_filters)
        self.ui.checkBox_ARP.stateChanged.connect(self.apply_filters)
        self.ui.checkBox_DHCP.stateChanged.connect(self.apply_filters)

    def intercept_links(self):
        """
        Hijacks the 'OpenExternalLinks' feature so we can open them 
        as a standard user, not root.
        """
        # List of all clickable labels in your UI
        labels = [
            self.ui.ref_MAIN, self.ui.ref_DNS, self.ui.ref_TCP, 
            self.ui.ref_PING, self.ui.ref_CLI, self.ui.ref_DHCP, 
            self.ui.ref_ARP
        ]
        
        for label in labels:
            # Disable default Qt behavior (which crashes as root)
            label.setOpenExternalLinks(False)
            # Connect to our custom safe handler
            label.linkActivated.connect(self.open_safe_link)

    # --- HELPER: RUN AS NORMAL USER ---
    def run_command_as_user(self, cmd_list):
        """
        Demotes privileges from ROOT to the original SUDO_USER 
        to run GUI apps like Browsers and Terminals safely.
        """
        user = os.environ.get('SUDO_USER')
        if user and platform.system() == "Linux":
            # Running as root via sudo, need to downgrade
            final_cmd = ['sudo', '-u', user] + cmd_list
            try:
                subprocess.Popen(final_cmd)
            except Exception as e:
                print(f"Error launching user command: {e}")
        else:
            # Already a normal user (or Windows), run normally
            subprocess.Popen(cmd_list)

    # --- LOGIC HANDLERS ---

    def start_capture(self):
        if not self.thread.isRunning():
            self.thread.start()
            self.ui.statusbar.showMessage("Status: Capturing Live Traffic...")
            self.ui.pushButton_Start.setEnabled(False)
            self.ui.pushButton_Stop.setEnabled(True)

    def stop_capture(self):
        if self.thread.isRunning():
            self.thread.stop()
            self.ui.statusbar.showMessage("Status: Capture Stopped")
            self.ui.pushButton_Start.setEnabled(True)
            self.ui.pushButton_Stop.setEnabled(False)

    def clear_table(self):
        self.all_packets.clear()
        self.ui.tableWidget.setRowCount(0)
        self.ui.statusbar.showMessage("Status: Table Cleared")

    def on_packet_received(self, packet_dict):
        self.all_packets.append(packet_dict)
        if self.check_filter(packet_dict):
            self.add_row_to_gui(packet_dict)

    def add_row_to_gui(self, data):
        row = self.ui.tableWidget.rowCount()
        self.ui.tableWidget.insertRow(row)
        self.ui.tableWidget.setItem(row, 0, QTableWidgetItem(data["time"]))
        self.ui.tableWidget.setItem(row, 1, QTableWidgetItem(data["protocol"]))
        self.ui.tableWidget.setItem(row, 2, QTableWidgetItem(data["src"]))
        self.ui.tableWidget.setItem(row, 3, QTableWidgetItem(data["dst"]))
        self.ui.tableWidget.setItem(row, 4, QTableWidgetItem(data["flag"]))
        self.ui.tableWidget.setItem(row, 5, QTableWidgetItem(data["summary"]))
        self.ui.tableWidget.scrollToBottom()

    def check_filter(self, packet):
        proto = packet["protocol"]
        if proto == "TCP" and self.ui.checkBox_TCP.isChecked(): return True
        if proto == "UDP" and self.ui.checkBox_UDP.isChecked(): return True
        if proto == "ICMP" and self.ui.checkBox_ICMP.isChecked(): return True
        if proto == "ARP" and self.ui.checkBox_ARP.isChecked(): return True
        if proto == "DNS" and self.ui.checkBox_DNS.isChecked(): return True
        if proto == "DHCP" and self.ui.checkBox_DHCP.isChecked(): return True
        return False

    def apply_filters(self):
        self.ui.tableWidget.setRowCount(0)
        for packet in self.all_packets:
            if self.check_filter(packet):
                self.add_row_to_gui(packet)

    # --- TRAFFIC GENERATION & TOOLS ---

    def open_terminal(self):
        """Opens terminal safely using the original user"""
        if platform.system() == "Linux":
            self.run_command_as_user(["gnome-terminal"])
        else:
            subprocess.Popen(["start", "cmd"], shell=True)

    def open_safe_link(self, url):
        """Opens browser safely using the original user"""
        if platform.system() == "Linux":
            self.run_command_as_user(["xdg-open", url])
        else:
            import webbrowser
            webbrowser.open(url)

    def generate_ping(self):
        self.ui.statusbar.showMessage("Generating ICMP Traffic...")
        # Ping does NOT need to be demoted, it's fine as root
        subprocess.Popen(["ping", "-c", "4", "8.8.8.8"])

    def generate_dns(self):
        self.ui.statusbar.showMessage("Generating DNS Traffic...")
        subprocess.Popen(["nslookup", "google.com"])