import sys
import subprocess
import platform
import os
import time
from PyQt5 import QtWidgets, QtCore, QtGui
from PyQt5.QtWidgets import QDialog, QVBoxLayout, QTextEdit, QLineEdit, QTableWidgetItem
from PyQt5.QtCore import QThread, pyqtSignal, QProcess

# Import View and Model
from ui_FrontendUI import Ui_MainWindow
import style_Manager
from backend import PacketSniffer
from scapy.all import sniff, send, ARP, Ether, DHCP, BOOTP, IP, UDP

# ---------------------------------------------------------
# NEW: EMBEDDED TERMINAL WIDGET
# ---------------------------------------------------------
# ---------------------------------------------------------
# NEW: EMBEDDED TERMINAL WIDGET (With Stop Button)
# ---------------------------------------------------------
class EmbeddedTerminal(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Network CLI (Root Access)")
        self.resize(600, 450)
        self.setStyleSheet("background-color: #1e1e1e; color: #00ff00; font-family: Monospace;")

        # Layout
        layout = QVBoxLayout()
        
        # 1. The Output Area (Read-Only)
        self.output_area = QTextEdit()
        self.output_area.setReadOnly(True)
        self.output_area.setStyleSheet("border: none; font-size: 12px;")
        layout.addWidget(self.output_area)

        # 2. The Input Line
        self.input_line = QLineEdit()
        self.input_line.setPlaceholderText("Enter command (e.g., ping 8.8.8.8)...")
        self.input_line.setStyleSheet("border: 1px solid #333; background-color: #252526; color: white; padding: 5px;")
        self.input_line.returnPressed.connect(self.run_command)
        layout.addWidget(self.input_line)

        # 3. The Stop Button (Crucial for Ping!)
        self.stop_btn = QtWidgets.QPushButton("STOP COMMAND (Ctrl+C)")
        self.stop_btn.setStyleSheet("background-color: #d32f2f; color: white; padding: 5px; font-weight: bold;")
        self.stop_btn.clicked.connect(self.kill_command)
        layout.addWidget(self.stop_btn)

        self.setLayout(layout)

        # Process Handler
        self.process = QProcess(self)
        self.process.readyReadStandardOutput.connect(self.handle_stdout)
        self.process.readyReadStandardError.connect(self.handle_stderr)
        self.process.finished.connect(self.command_finished)
        
        # Initial Message
        self.output_area.append("Welcome to NetTool CLI [v1.0]")
        self.output_area.append(f"Logged in as: {os.environ.get('USER', 'root')}")
        self.output_area.append("Type 'ping 8.8.8.8' to test. Press STOP to end it.\n")

    def run_command(self):
        cmd = self.input_line.text().strip()
        if not cmd: return

        self.output_area.append(f"$ {cmd}")
        self.input_line.clear()

        if cmd == "clear":
            self.output_area.clear()
            return
        elif cmd == "exit":
            self.close()
            return

        # If a process is already running, kill it first
        if self.process.state() == QProcess.Running:
            self.process.kill()

        # Start the process
        self.process.start("sh", ["-c", cmd])

    def kill_command(self):
        if self.process.state() == QProcess.Running:
            self.process.kill()
            self.output_area.append("\n[Process Interrupted by User]")

    def handle_stdout(self):
        data = self.process.readAllStandardOutput().data().decode()
        self.output_area.insertPlainText(data)
        self.output_area.moveCursor(QtGui.QTextCursor.End)

    def handle_stderr(self):
        data = self.process.readAllStandardError().data().decode()
        self.output_area.insertPlainText(data)
        self.output_area.moveCursor(QtGui.QTextCursor.End)

    def command_finished(self):
        self.output_area.append("\n") # Add spacing after command ends

# ---------------------------------------------------------
# WORKER THREAD (Scapy)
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
            except OSError:
                # NETWORK DOWN ERROR:
                # The interface was just disabled (DHCP Reset).
                # Do NOT break. Just wait a bit and try again.
                print("[-] Network interface is down. Pausing sniffer...")
                time.sleep(1)
                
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
        
        self.setMaximumSize(16777215, 16777215)
        self.setMinimumSize(800, 600)
        self.showMaximized()

        # Force Filters ON
        self.ui.checkBox_TCP.setChecked(True)
        self.ui.checkBox_UDP.setChecked(True)
        self.ui.checkBox_ICMP.setChecked(True)
        self.ui.checkBox_ARP.setChecked(True)
        self.ui.checkBox_DNS.setChecked(True)
        self.ui.checkBox_DHCP.setChecked(True)

        self.all_packets = [] 
        self.latency_log = []
        
        # CHANGE "enp0s3" TO YOUR INTERFACE
        self.thread = SnifferThread(interface="enp0s3")
        self.thread.packet_received.connect(self.on_packet_received)

        self.connect_signals()
        self.intercept_links()

        # Initialize Terminal Instance (Hidden by default)
        self.terminal_window = None 

        self.ui.pushButton_Start.setEnabled(True)
        self.ui.pushButton_Stop.setEnabled(False)

    def connect_signals(self):
        self.ui.pushButton_Start.clicked.connect(self.start_capture)
        self.ui.pushButton_Stop.clicked.connect(self.stop_capture)
        self.ui.pushButton_Clear.clicked.connect(self.clear_table)

        # Traffic Generation
        self.ui.pushButton_PING.clicked.connect(self.generate_ping)
       # self.ui.pushButton_DNS.clicked.connect(self.generate_dns)
        
        # LINKED TO NEW EMBEDDED TERMINAL
        self.ui.pushButton_CLI.clicked.connect(self.open_terminal) 
        
        self.ui.pushButton_ARP.clicked.connect(self.generate_arp)
        self.ui.pushButton_DHCP.clicked.connect(self.generate_dhcp)

        # Filters
        for box in [self.ui.checkBox_TCP, self.ui.checkBox_UDP, self.ui.checkBox_DNS, 
                    self.ui.checkBox_ICMP, self.ui.checkBox_ARP, self.ui.checkBox_DHCP]:
            box.stateChanged.connect(self.apply_filters)

    def intercept_links(self):
        labels = [
            self.ui.ref_MAIN, self.ui.ref_DNS, self.ui.ref_TCP, 
            self.ui.ref_PING, self.ui.ref_CLI, self.ui.ref_DHCP, 
            self.ui.ref_ARP
        ]
        for label in labels:
            label.setOpenExternalLinks(False)
            label.linkActivated.connect(self.open_safe_link)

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


            #log write  after stoping the capture
            if hasattr(self, 'latency_log') and self.latency_log:
                import csv
                with open('latency_results.csv', 'w', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(["Packet_Sequence", "Latency_ms"])
                    for i, val in enumerate(self.latency_log):
                        writer.writerow([i + 1, f"{val:.4f}"])
                print(" Latency Log Saved successfully!")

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

        columns = ["time", "protocol", "src", "dst", "flag", "summary"]
        
        for col_index, key in enumerate(columns):
            text_content = str(data[key])
            item = QTableWidgetItem(text_content)
            item.setToolTip(text_content)  # Show full content on hover
            self.ui.tableWidget.setItem(row, col_index, item)
            
        self.ui.tableWidget.scrollToBottom()
        
        # DELEGATE STYLING TO MANAGER
        style_Manager.colorize_row(self.ui.tableWidget, row, data["protocol"])

        #for latency evaluation and logging it
        MAX_SAMPLE_SIZE = 1000
        if len(self.latency_log) < MAX_SAMPLE_SIZE:
            display_time = time.time()
            capture_time = data.get("capture_time",display_time)
            latency_ms = (display_time - capture_time) * 1000
            self.latency_log.append(latency_ms)

            if len(self.latency_log) == MAX_SAMPLE_SIZE:
                print(f"[✔] Thesis Sample Complete: {MAX_SAMPLE_SIZE} packets recorded.")
                print("    You can now Stop and Close the app to save the CSV.")


    def check_filter(self, packet):
        """
        Decides if a packet should be shown.
        Fixes the issue where DNS/DHCP were hidden if UDP was unchecked.
        """
        proto = packet["protocol"]
        
        # --- 1. SPECIFIC PROTOCOL CHECKS (High Priority) ---
        # Check these FIRST. If the user specifically wants DNS, 
        # we show it regardless of what the UDP box says.
        
        if proto == "DNS" and self.ui.checkBox_DNS.isChecked():
            return True
            
        if proto == "DHCP" and self.ui.checkBox_DHCP.isChecked():
            return True
            
        if proto == "ARP" and self.ui.checkBox_ARP.isChecked():
            return True
            
        if proto == "ICMP" and self.ui.checkBox_ICMP.isChecked():
            return True

        # --- 2. GENERAL TRANSPORT CHECKS (Low Priority) ---
        # If the packet wasn't caught above, we check the "Broad" categories.
        # This allows "Show all UDP" to still include DNS/DHCP if those specific boxes are OFF.
        
        # TCP Group (HTTP, HTTPS, SSH, FTP are all TCP-based)
        tcp_group = ["TCP", "HTTP", "HTTPS", "SSH", "FTP"]
        if proto in tcp_group and self.ui.checkBox_TCP.isChecked():
            return True
            
        # UDP Group (DNS, DHCP, NTP are all UDP-based)
        udp_group = ["UDP", "DNS", "DHCP", "NTP"]
        if proto in udp_group and self.ui.checkBox_UDP.isChecked():
            return True
            
        return False

    def apply_filters(self):
        self.ui.tableWidget.setRowCount(0)
        for packet in self.all_packets:
            if self.check_filter(packet):
                self.add_row_to_gui(packet)

    # --- TRAFFIC GENERATION & TOOLS ---
    
    # NEW: Opens the Inbuilt Terminal instead of xterm
    def open_terminal(self):
        if self.terminal_window is None:
            self.terminal_window = EmbeddedTerminal(self)
        self.terminal_window.show()
        self.terminal_window.raise_()
        self.terminal_window.activateWindow()
    
    def open_safe_link(self, url):
        """
        Simple, standard browser opening.
        Works because we are now running as a normal user!
        """
        import webbrowser
        webbrowser.open(url)

    def generate_ping(self):
        self.ui.statusbar.showMessage("Generating ICMP Traffic...")
        subprocess.Popen(["ping", "-c", "4", "8.8.8.8"])

    def generate_dns(self):
        self.ui.statusbar.showMessage("Generating DNS Traffic...")
        subprocess.Popen(["nslookup", "google.com"])

    def generate_arp(self):
        self.ui.statusbar.showMessage("Generating ARP Broadcast...")
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, pdst="192.168.1.1")
        send(pkt, verbose=0)

    # --- NEW: SYSTEMD-FRIENDLY DHCP GENERATION ---
    def generate_dhcp(self):
        """
        Forces a DHCP DORA cycle. 
        Uses 'pkexec' or 'nmcli' to bypass the permission error cleanly.
        """
        self.ui.statusbar.showMessage("Generating DHCP DORA Traffic...")
        
        # Ensure you are using the correct interface name (check 'ip a')
        interface = "enp0s3" 

        def run_dhcp_cycle():
            # STRATEGY 1: Try NetworkManager (nmcli) first.
            # On Ubuntu Desktop, normal users can often do this WITHOUT a password!
            try:
                print("[*] Trying nmcli (NetworkManager)...")
                # Disconnect
                subprocess.run(["nmcli", "dev", "disconnect", interface], check=True)
                time.sleep(2) 
                # Reconnect (Triggers DORA)
                subprocess.run(["nmcli", "dev", "connect", interface], check=True)
                return # If successful, stop here
            except:
                print("[!] nmcli failed, falling back to pkexec...")

            # STRATEGY 2: Use 'pkexec' (PolicyKit)
            # This will pop up a GUI Password Prompt to the user.
            try:
                # 1. Interface Down
                subprocess.run(["pkexec", "ip", "link", "set", "dev", interface, "down"], check=True)
                time.sleep(2)
                
                # 2. Interface Up (Triggers DHCP Discover)
                subprocess.run(["pkexec", "ip", "link", "set", "dev", interface, "up"], check=True)
                
            except Exception as e:
                print(f"DHCP Generation Error: {e}")

        # Run in background so GUI doesn't freeze
        import threading
        t = threading.Thread(target=run_dhcp_cycle)
        t.start()