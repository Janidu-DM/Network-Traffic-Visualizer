from PyQt5.QtCore import (QCoreApplication, QMetaObject, QSize, Qt)
from PyQt5.QtGui import QFont
from PyQt5.QtWidgets import *

class Ui_MainWindow(object):
    def setupUi(self, MainWindow):
        if MainWindow.objectName():
            MainWindow.setObjectName(u"MainWindow")
        
        # 1. REMOVE FIXED SIZES
        # We set a minimum, but allow it to shrink/grow
        MainWindow.resize(1000, 600) 
        MainWindow.setMinimumSize(QSize(800, 500)) 

        self.centralwidget = QWidget(MainWindow)
        self.centralwidget.setObjectName(u"centralwidget")

        # --- MAIN LAYOUT (Horizontal) ---
        # This splits the screen into: [ Left Sidebar ] | [ Right Content ]
        self.main_layout = QHBoxLayout(self.centralwidget)
        self.main_layout.setContentsMargins(10, 10, 10, 10)
        self.main_layout.setSpacing(10)

        # =======================================================
        # LEFT SIDEBAR (FILTERS)
        # =======================================================
        self.groupBox_filters = QGroupBox(self.centralwidget)
        self.groupBox_filters.setObjectName(u"groupBox_filters")
        self.groupBox_filters.setMinimumWidth(220)
        self.groupBox_filters.setMaximumWidth(220) # Keep sidebar fixed width
        
        # Sidebar Layout (Vertical)
        self.sidebar_layout = QVBoxLayout(self.groupBox_filters)
        self.sidebar_layout.setSpacing(15)

        # Filter Header
        self.label_1 = QLabel("FILTERS")
        self.label_1.setObjectName(u"label_1")
        self.sidebar_layout.addWidget(self.label_1)

        # Checkboxes
        self.checkBox_TCP = QCheckBox("TCP / HTTP")
        self.checkBox_TCP.setObjectName(u"checkBox_TCP")
        self.sidebar_layout.addWidget(self.checkBox_TCP)
        
        self.checkBox_UDP = QCheckBox("UDP")
        self.sidebar_layout.addWidget(self.checkBox_UDP)
        
        self.checkBox_DNS = QCheckBox("DNS")
        self.sidebar_layout.addWidget(self.checkBox_DNS)
        
        self.checkBox_DHCP = QCheckBox("DHCP")
        self.sidebar_layout.addWidget(self.checkBox_DHCP)
        
        self.checkBox_ARP = QCheckBox("ARP")
        self.sidebar_layout.addWidget(self.checkBox_ARP)
        
        self.checkBox_ICMP = QCheckBox("ICMP (Ping)")
        self.sidebar_layout.addWidget(self.checkBox_ICMP)

        # Spacer (Pushes Generators to the bottom)
        self.sidebar_layout.addStretch()

        # Generators Header
        self.label = QLabel("GENERATORS")
        self.label.setObjectName(u"label")
        self.sidebar_layout.addWidget(self.label)

        # Generator Buttons
        self.pushButton_PING = QPushButton("GENERATE PING")
        self.pushButton_PING.setObjectName(u"pushButton_PING")
        self.sidebar_layout.addWidget(self.pushButton_PING)
        
        self.pushButton_ARP = QPushButton("GENERATE ARP")
        self.pushButton_ARP.setObjectName(u"pushButton_ARP")
        self.sidebar_layout.addWidget(self.pushButton_ARP)
        
        self.pushButton_DHCP = QPushButton("TRIGGER DHCP")
        self.pushButton_DHCP.setObjectName(u"pushButton_DHCP")
        self.sidebar_layout.addWidget(self.pushButton_DHCP)
        
        self.pushButton_CLI = QPushButton(">_ OPEN CLI")
        self.pushButton_CLI.setObjectName(u"pushButton_CLI")
        self.pushButton_CLI.setMinimumHeight(40)
        self.sidebar_layout.addWidget(self.pushButton_CLI)

        # Add Sidebar to Main Layout
        self.main_layout.addWidget(self.groupBox_filters)

        # =======================================================
        # RIGHT CONTENT AREA
        # =======================================================
        # We use a Vertical Layout for: [ Header ] -> [ Table ] -> [ References ]
        self.right_layout = QVBoxLayout()
        
        # -- 1. TOP HEADER (Title + Buttons) --
        self.header_layout = QHBoxLayout()
        
        self.label_2 = QLabel("NETWORK TRAFFIC VISUALIZER")
        self.label_2.setObjectName(u"label_2")
        self.label_2.setAlignment(Qt.AlignCenter)
        self.header_layout.addWidget(self.label_2, stretch=1) # Takes up available space

        # Buttons Group
        self.pushButton_Start = QPushButton("START")
        self.pushButton_Start.setObjectName(u"pushButton_Start")
        self.header_layout.addWidget(self.pushButton_Start)

        self.pushButton_Stop = QPushButton("STOP")
        self.pushButton_Stop.setObjectName(u"pushButton_Stop")
        self.header_layout.addWidget(self.pushButton_Stop)

        self.pushButton_Clear = QPushButton("CLEAR")
        self.pushButton_Clear.setObjectName(u"pushButton_Clear")
        self.header_layout.addWidget(self.pushButton_Clear)

        self.right_layout.addLayout(self.header_layout)

        # -- 2. TABLE (Expands to fill space) --
        self.tableWidget = QTableWidget()
        self.tableWidget.setMouseTracking(True)  # Enable hover events
        self.tableWidget.setObjectName(u"tableWidget")
        self.tableWidget.setColumnCount(6)
        
        # Define Headers
        headers = ["Time", "Protocol", "Source", "Destination", "Flag", "Info"]
        for i, h in enumerate(headers):
            item = QTableWidgetItem(h)
            self.tableWidget.setHorizontalHeaderItem(i, item)

        # --- SMART COLUMN SIZING ---
        header = self.tableWidget.horizontalHeader()
        
        # 1. Allow User to Resize Columns (Interactive)
        header.setSectionResizeMode(QHeaderView.Interactive)
        
        # 2. Set Default Widths for the Small Columns
        self.tableWidget.setColumnWidth(0, 90)   # Time
        self.tableWidget.setColumnWidth(1, 80)   # Protocol
        self.tableWidget.setColumnWidth(2, 130)  # Source IP
        self.tableWidget.setColumnWidth(3, 130)  # Destination IP
        self.tableWidget.setColumnWidth(4, 80)   # Flag (SYN/ACK)

        # 3. Force the "Info" Column (Index 5) to Stretch automatically
        header.setSectionResizeMode(5, QHeaderView.Stretch)
        
        self.right_layout.addWidget(self.tableWidget)

        # -- 3. REFERENCES (Bottom Panel) --
        self.groupBox_ref = QGroupBox("Learning Resources")
        self.groupBox_ref.setObjectName(u"groupBox_ref")
        self.groupBox_ref.setMaximumHeight(100) # Keep it short

        # Use Grid Layout for Links so they wrap nicely
        self.ref_layout = QGridLayout(self.groupBox_ref)
        
        self.ref_CLI = QLabel()
        self.ref_CLI.setOpenExternalLinks(True)
        self.ref_layout.addWidget(self.ref_CLI, 0, 0)
        
        self.ref_TCP = QLabel()
        self.ref_TCP.setOpenExternalLinks(True)
        self.ref_layout.addWidget(self.ref_TCP, 0, 1)
        
        self.ref_DHCP = QLabel()
        self.ref_DHCP.setOpenExternalLinks(True)
        self.ref_layout.addWidget(self.ref_DHCP, 0, 2)
        
        self.ref_ARP = QLabel()
        self.ref_ARP.setOpenExternalLinks(True)
        self.ref_layout.addWidget(self.ref_ARP, 0, 3)

        self.ref_DNS = QLabel()
        self.ref_DNS.setOpenExternalLinks(True)
        self.ref_layout.addWidget(self.ref_DNS, 1, 0)
        
        self.ref_PING = QLabel()
        self.ref_PING.setOpenExternalLinks(True)
        self.ref_layout.addWidget(self.ref_PING, 1, 1)

        self.ref_MAIN = QLabel()
        self.ref_MAIN.setOpenExternalLinks(True)
        self.ref_layout.addWidget(self.ref_MAIN, 1, 2)

        self.right_layout.addWidget(self.groupBox_ref)

        # Add Right Layout to Main Layout
        self.main_layout.addLayout(self.right_layout)

        MainWindow.setCentralWidget(self.centralwidget)
        self.statusbar = QStatusBar(MainWindow)
        self.statusbar.setObjectName(u"statusbar")
        MainWindow.setStatusBar(self.statusbar)

        # --- LINKS CONFIGURATION ---
        self.Links = {
            "MAIN": ("See all articles", "https://nimsara3.github.io/Notes/#/"),
            "DNS": ("How DNS work?", "https://nimsara3.github.io/Notes/#/note/dns?id=_4-step-by-step-how-dns-works"),
            "TCP": ("TCP: 3-way handshake", "https://nimsara3.github.io/Notes/#/note/tcp?id=_3-tcp-connection-establishment-three-way-handshake"),
            "PING": ("PING: ICMP Echo", "https://nimsara3.github.io/Notes/#/note/icmp?id=_4-using-ping-to-see-icmp-in-action"),
            "CLI": ("Generate traffic with CLI", "https://nimsara3.github.io/Notes/#/note/cli?id=_1-generate-network-traffic-with-cli"),
            "DHCP": ("DHCP: DORA process", "https://nimsara3.github.io/Notes/#/note/dhcp?id=_4-step-by-step-dhcp-operation"),
            "ARP": ("Why ARP?", "https://nimsara3.github.io/Notes/#/note/arp?id=_1-what-is-arp"),
        }
        self.set_links()
        self.retranslateUi(MainWindow)
        QMetaObject.connectSlotsByName(MainWindow)

    def set_links(self):
        # Helper to set text and links
        self._set_ref_link(self.ref_MAIN, *self.Links["MAIN"])
        self._set_ref_link(self.ref_DNS,  *self.Links["DNS"])
        self._set_ref_link(self.ref_TCP,  *self.Links["TCP"])
        self._set_ref_link(self.ref_PING, *self.Links["PING"])
        self._set_ref_link(self.ref_CLI,  *self.Links["CLI"])
        self._set_ref_link(self.ref_DHCP, *self.Links["DHCP"])
        self._set_ref_link(self.ref_ARP,  *self.Links["ARP"])

    def _set_ref_link(self, label, text, url):
        label.setText(f'<a href="{url}" style="color:#00bcd4; text-decoration: none;">{text}</a>')
        label.setOpenExternalLinks(False)

    def retranslateUi(self, MainWindow):
        MainWindow.setWindowTitle(QCoreApplication.translate("MainWindow", u"Network Sniffer Tool", None))
        # (Most text is set directly in the layout setup above)