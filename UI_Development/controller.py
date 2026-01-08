from PyQt5 import QtWidgets
import sys
from PyQt5.QtWidgets import QApplication, QMainWindow, QTableWidgetItem
from ui_FrontendUI import Ui_MainWindow
import subprocess
from traffic_controller import MockTrafficController

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.ui = Ui_MainWindow()
        self.ui.setupUi(self)

        self.all_packets = [] #stores all traffic
    
        self.setup_table()
        self.connect_signals()
        self.traffic_controller = MockTrafficController()
        self.traffic_controller.packet_signal.connect(self.receive_packet)
        

    def start_capture(self):
        self.traffic_controller.start()
        self.ui.pushButton_Start.setEnabled(False)
        self.ui.pushButton_Stop.setEnabled(True)
        self.statusBar().showMessage("Mock capture started")
        
       
    def stop_capture(self):
        self.traffic_controller.stop()
        self.ui.pushButton_Start.setEnabled(True)
        self.ui.pushButton_Stop.setEnabled(False)
        self.statusBar().showMessage("Mock capture stopped")

    def clear_table(self):
        self.all_packets.clear()
        self.ui.tableWidget.setRowCount(0)
        self.statusBar().showMessage("Traffic table cleared")

       

    def setup_table(self):
        self.ui.tableWidget.setColumnCount(6)
        self.ui.tableWidget.setHorizontalHeaderLabels(
            ["Time", "Protocol", "Source", "Destination", "Flag", "Summary"]
        )
    
    def connect_signals(self):

        self.ui.pushButton_Start.setEnabled(True)
        self.ui.pushButton_Stop.setEnabled(False)

        self.ui.pushButton_Start.clicked.connect(self.start_capture)
        self.ui.pushButton_Stop.clicked.connect(self.stop_capture)

        self.ui.pushButton_Clear.clicked.connect(self.clear_table)


        self.ui.checkBox_TCP.stateChanged.connect(self.apply_filters)
        self.ui.checkBox_UDP.stateChanged.connect(self.apply_filters)
        self.ui.checkBox_DNS.stateChanged.connect(self.apply_filters)

        self.ui.pushButton_PING.clicked.connect(self.generate_ping)
        self.ui.pushButton_ARP.clicked.connect(self.generate_arp)
        self.ui.pushButton_DHCP.clicked.connect(self.generate_dhcp)
        self.ui.pushButton_CLI.clicked.connect(self.open_terminal)  

  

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
        self.all_packets.append(packet_data)
        self.apply_filters()


app = QtWidgets.QApplication(sys.argv)
window = MainWindow()
window.show()
sys.exit(app.exec_())
