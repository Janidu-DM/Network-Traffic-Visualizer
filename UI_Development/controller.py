from PyQt5 import QtWidgets
import sys
from PyQt5.QtWidgets import QApplication, QMainWindow, QTableWidgetItem
from PyQt5.QtCore import QTimer
from ui_FrontendUI import Ui_MainWindow
from mock_data import generate_packet
import subprocess
from traffic_controller import TrafficThread

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.ui = Ui_MainWindow()
        self.ui.setupUi(self)

        self.all_packets = [] #stores all traffic
    
        self.setup_table()
        self.connect_signals()
        self.start_simulation()
        self.traffic_thread = TrafficThread()
        self.traffic_thread.packet_signal.connect(self.receive_packet)
        self.traffic_thread.start()


    def setup_table(self):
        self.ui.tableWidget.setColumnCount(6)
        self.ui.tableWidget.setHorizontalHeaderLabels(
            ["Time", "Protocol", "Source", "Destination", "Flag", "Summary"]
        )
    
    def connect_signals(self):
        self.ui.checkBox_TCP.stateChanged.connect(self.apply_filters)
        self.ui.checkBox_UDP.stateChanged.connect(self.apply_filters)
        self.ui.checkBox_DNS.stateChanged.connect(self.apply_filters)

        self.ui.pushButton_PING.clicked.connect(self.generate_ping)
        self.ui.pushButton_ARP.clicked.connect(self.generate_arp)
        self.ui.pushButton_DHCP.clicked.connect(self.generate_dhcp)
        self.ui.pushButton_CLI.clicked.connect(self.open_terminal)  

    def start_simulation(self): 
        self.timer = QTimer()
        self.timer.timeout.connect(self.add_mock_packet)
        self.timer.start(1000)  # Add a new packet every second

    def add_mock_packet(self):
        packet = generate_packet()
        self.all_packets.append(packet)
        self.apply_filters()  

    def add_row(self, packet):
        row = self.ui.tableWidget.rowCount()
        self.ui.tableWidget.insertRow(row)

        self.ui.tableWidget.setItem(row, 0, QTableWidgetItem(packet["time"]))
        self.ui.tableWidget.setItem(row, 1, QTableWidgetItem(packet["protocol"]))
        self.ui.tableWidget.setItem(row, 2, QTableWidgetItem(packet["src"]))
        self.ui.tableWidget.setItem(row, 3, QTableWidgetItem(packet["dst"]))
        self.ui.tableWidget.setItem(row, 4, QTableWidgetItem(packet["flag"]))
        self.ui.tableWidget.setItem(row, 5, QTableWidgetItem(packet["summary"]))

    def apply_filters(self):
        self.ui.tableWidget.setRowCount(0)

        active = []
        if self.ui.checkBox_TCP.isChecked():
            active.append("TCP")
        if self.ui.checkBox_UDP.isChecked():
            active.append("UDP")
        if self.ui.checkBox_DNS.isChecked():
            active.append("DNS")
        if self.ui.checkBox_DHCP.isChecked():
            active.append("DHCP")
        if self.ui.checkBox_ARP.isChecked():
            active.append("ARP")
        if self.ui.checkBox_ICMP.isChecked():
            active.append("ICMP")

        for packet in self.all_packets:
            if not active or packet["protocol"] in active:
                self.add_row(packet)


    def generate_ping(self):
        self.all_packets.append({
            "time": "NOW",
            "protocol": "ICMP",
            "src": "192.168.1.10",
            "dst": "8.8.8.8",
            "flag": "REQ",
            "summary": "Ping traffic"
        })
        self.apply_filters()
    
    def generate_arp(self):
        self.all_packets.append({
            "time": "NOW",
            "protocol": "ARP",
            "src": "192.168.1.10",
            "dst": "192.168.1.1",
            "flag": "REQ",
            "summary": "ARP request"
        })
        self.apply_filters()
    
    def generate_dhcp(self):
        self.all_packets.append({
            "time": "NOW",
            "protocol": "DHCP",
            "src": "0.0.0.0",
            "dst": "255.255.255.255",
            "flag": "DISCOVER",
            "summary": "DHCP Discover message"
        })
        self.apply_filters()
    


    def open_terminal(self):
        import platform, subprocess   
                
        if platform.system() == "Windows":
            subprocess.Popen(["cmd.exe", "/k"],    # For Windows
            creationflags = subprocess.CREATE_NEW_CONSOLE )
 
        elif platform.system() == "Linux":
            subprocess.Popen(["gnome-terminal"])

    def receive_packet(self, packet_data):
        row_position = self.tableWidget.rowCount()
        self.ui.tableWidget.insertRow(row_position)
        self.ui.tableWidget.setItem(row_position, 0, QTableWidgetItem(packet_data['time']))
        self.ui.tableWidget.setItem(row_position, 1, QTableWidgetItem(packet_data['protocol']))
        self.ui.tableWidget.setItem(row_position, 2, QTableWidgetItem(packet_data['src']))
        self.ui.tableWidget.setItem(row_position, 3, QTableWidgetItem(packet_data['dst']))
        self.ui.tableWidget.setItem(row_position, 4, QTableWidgetItem(packet_data['flag']))
        self.ui.tableWidget.setItem(row_position, 5, QTableWidgetItem(packet_data['summary']))



app = QtWidgets.QApplication(sys.argv)
window = MainWindow()
window.show()
sys.exit(app.exec_())
