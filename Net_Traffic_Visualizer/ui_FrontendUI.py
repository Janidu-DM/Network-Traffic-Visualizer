from PyQt5.QtCore import (QCoreApplication, QMetaObject, QObject, QPoint,
    QRect, QSize, QUrl, Qt)
from PyQt5.QtGui import (QBrush, QColor, QConicalGradient, QCursor, QFont,
    QFontDatabase, QIcon, QLinearGradient, QPalette, QPainter, QPixmap,
    QRadialGradient)
from PyQt5.QtWidgets import *

#Separating Links to avoid hardcoding them directly to the UI
Links = {
    "MAIN": ("See all articles", "https://nimsara3.github.io/Button-Descriptions/#/"),
    "DNS": ("How DNS work?", "https://nimsara3.github.io/Button-Descriptions/#/note/dns?id=_4-step-by-step-how-dns-works"),
    "TCP": ("TCP: Three-way handshake", "https://nimsara3.github.io/Button-Descriptions/#/note/tcp?id=_3-tcp-connection-establishment-three-way-handshake"),
    "PING": ("PING: ICMP Echo requests", "https://nimsara3.github.io/Button-Descriptions/#/note/icmp?id=_4-using-ping-to-see-icmp-in-action"),
    "CLI": ("Generate traffic with a CLI", "https://github.com/example/repo1"),
    "DHCP": ("DHCP: DORA process", "https://nimsara3.github.io/Button-Descriptions/#/note/dhcp?id=_4-step-by-step-dhcp-operation"),
    "ARP": ("Why ARP?", "https://nimsara3.github.io/Button-Descriptions/#/note/arp?id=_1-what-is-arp"),
}



class Ui_MainWindow(object):
    def setupUi(self, MainWindow):
        if MainWindow.objectName():
            MainWindow.setObjectName(u"MainWindow")
        MainWindow.setWindowModality(Qt.ApplicationModal)
        MainWindow.resize(1280, 720)
        MainWindow.setMinimumSize(QSize(1280, 720))
        MainWindow.setMaximumSize(QSize(1280, 720))
        self.centralwidget = QWidget(MainWindow)
        self.centralwidget.setObjectName(u"centralwidget")
        self.groupBox_filters = QGroupBox(self.centralwidget)
        self.groupBox_filters.setObjectName(u"groupBox_filters")
        self.groupBox_filters.setGeometry(QRect(0, 0, 191, 701))
        self.label_1 = QLabel(self.groupBox_filters)
        self.label_1.setObjectName(u"label_1")
        self.label_1.setGeometry(QRect(70, 30, 71, 21))
        font = QFont()
        font.setPointSize(11)
        font.setBold(True)
        font.setWeight(75)
        self.label_1.setFont(font)
        self.checkBox_TCP = QCheckBox(self.groupBox_filters)
        self.checkBox_TCP.setObjectName(u"checkBox_TCP")
        self.checkBox_TCP.setGeometry(QRect(70, 70, 81, 20))
        font1 = QFont()
        font1.setPointSize(10)
        self.checkBox_TCP.setFont(font1)
        self.checkBox_UDP = QCheckBox(self.groupBox_filters)
        self.checkBox_UDP.setObjectName(u"checkBox_UDP")
        self.checkBox_UDP.setGeometry(QRect(70, 110, 81, 20))
        self.checkBox_UDP.setFont(font1)
        self.checkBox_DNS = QCheckBox(self.groupBox_filters)
        self.checkBox_DNS.setObjectName(u"checkBox_DNS")
        self.checkBox_DNS.setGeometry(QRect(70, 150, 81, 20))
        self.checkBox_DNS.setFont(font1)
        self.label = QLabel(self.groupBox_filters)
        self.label.setObjectName(u"label")
        self.label.setGeometry(QRect(20, 340, 151, 41))
        self.label.setFont(font)
        self.pushButton_PING = QPushButton(self.groupBox_filters)
        self.pushButton_PING.setObjectName(u"pushButton_PING")
        self.pushButton_PING.setGeometry(QRect(40, 390, 93, 28))
        self.pushButton_PING.setFont(font1)
        self.pushButton_ARP = QPushButton(self.groupBox_filters)
        self.pushButton_ARP.setObjectName(u"pushButton_ARP")
        self.pushButton_ARP.setGeometry(QRect(40, 440, 93, 28))
        self.pushButton_ARP.setFont(font1)
        self.pushButton_DHCP = QPushButton(self.groupBox_filters)
        self.pushButton_DHCP.setObjectName(u"pushButton_DHCP")
        self.pushButton_DHCP.setGeometry(QRect(40, 490, 93, 28))
        self.pushButton_DHCP.setFont(font1)
        self.pushButton_CLI = QPushButton(self.groupBox_filters)
        self.pushButton_CLI.setObjectName(u"pushButton_CLI")
        self.pushButton_CLI.setGeometry(QRect(30, 580, 131, 31))
        self.pushButton_CLI.setFont(font1)
        self.checkBox_DHCP = QCheckBox(self.groupBox_filters)
        self.checkBox_DHCP.setObjectName(u"checkBox_DHCP")
        self.checkBox_DHCP.setGeometry(QRect(70, 190, 81, 20))
        self.checkBox_DHCP.setFont(font1)
        self.checkBox_ARP = QCheckBox(self.groupBox_filters)
        self.checkBox_ARP.setObjectName(u"checkBox_ARP")
        self.checkBox_ARP.setGeometry(QRect(70, 230, 81, 20))
        self.checkBox_ARP.setFont(font1)
        self.checkBox_ICMP = QCheckBox(self.groupBox_filters)
        self.checkBox_ICMP.setObjectName(u"checkBox_ICMP")
        self.checkBox_ICMP.setGeometry(QRect(70, 270, 81, 20))
        self.checkBox_ICMP.setFont(font1)
        self.tableWidget = QTableWidget(self.centralwidget)
        if (self.tableWidget.columnCount() < 6):
            self.tableWidget.setColumnCount(6)
        font2 = QFont()
        font2.setBold(True)
        font2.setWeight(75)
        __qtablewidgetitem = QTableWidgetItem()
        __qtablewidgetitem.setFont(font2);
        self.tableWidget.setHorizontalHeaderItem(0, __qtablewidgetitem)
        __qtablewidgetitem1 = QTableWidgetItem()
        __qtablewidgetitem1.setFont(font2);
        self.tableWidget.setHorizontalHeaderItem(1, __qtablewidgetitem1)
        __qtablewidgetitem2 = QTableWidgetItem()
        __qtablewidgetitem2.setFont(font2);
        self.tableWidget.setHorizontalHeaderItem(2, __qtablewidgetitem2)
        __qtablewidgetitem3 = QTableWidgetItem()
        __qtablewidgetitem3.setFont(font2);
        self.tableWidget.setHorizontalHeaderItem(3, __qtablewidgetitem3)
        __qtablewidgetitem4 = QTableWidgetItem()
        __qtablewidgetitem4.setFont(font2);
        self.tableWidget.setHorizontalHeaderItem(4, __qtablewidgetitem4)
        __qtablewidgetitem5 = QTableWidgetItem()
        __qtablewidgetitem5.setFont(font2);
        self.tableWidget.setHorizontalHeaderItem(5, __qtablewidgetitem5)
        self.tableWidget.setObjectName(u"tableWidget")
        self.tableWidget.setGeometry(QRect(210, 100, 1041, 491))
        self.tableWidget.setMinimumSize(QSize(851, 0))
        self.tableWidget.setMidLineWidth(7)
        self.tableWidget.setWordWrap(True)
        self.groupBox_ref = QGroupBox(self.centralwidget)
        self.groupBox_ref.setObjectName(u"groupBox_ref")
        self.groupBox_ref.setGeometry(QRect(190, 600, 1091, 111))
        font3 = QFont()
        font3.setPointSize(11)
        font3.setBold(False)
        font3.setWeight(50)
        self.groupBox_ref.setFont(font3)
        self.ref_MAIN = QLabel(self.groupBox_ref)
        self.ref_MAIN.setObjectName(u"ref_MAIN")
        self.ref_MAIN.setGeometry(QRect(960, 70, 151, 31))
        font4 = QFont()
        font4.setPointSize(9)
        font4.setBold(False)
        font4.setWeight(50)
        self.ref_MAIN.setFont(font4)
        self.ref_MAIN.setCursor(QCursor(Qt.PointingHandCursor))
        self.ref_MAIN.setTextFormat(Qt.RichText)
        self.ref_MAIN.setOpenExternalLinks(True)
        self.ref_DNS = QLabel(self.groupBox_ref)
        self.ref_DNS.setObjectName(u"ref_DNS")
        self.ref_DNS.setGeometry(QRect(310, 70, 151, 31))
        self.ref_DNS.setFont(font4)
        self.ref_DNS.setCursor(QCursor(Qt.PointingHandCursor))
        self.ref_DNS.setTextFormat(Qt.RichText)
        self.ref_DNS.setOpenExternalLinks(True)
        self.ref_TCP = QLabel(self.groupBox_ref)
        self.ref_TCP.setObjectName(u"ref_TCP")
        self.ref_TCP.setGeometry(QRect(310, 30, 201, 31))
        self.ref_TCP.setFont(font4)
        self.ref_TCP.setCursor(QCursor(Qt.PointingHandCursor))
        self.ref_TCP.setTextFormat(Qt.RichText)
        self.ref_TCP.setOpenExternalLinks(True)
        self.ref_PING = QLabel(self.groupBox_ref)
        self.ref_PING.setObjectName(u"ref_PING")
        self.ref_PING.setGeometry(QRect(610, 70, 191, 31))
        self.ref_PING.setFont(font4)
        self.ref_PING.setCursor(QCursor(Qt.PointingHandCursor))
        self.ref_PING.setTextFormat(Qt.RichText)
        self.ref_PING.setOpenExternalLinks(True)
        self.ref_CLI = QLabel(self.groupBox_ref)
        self.ref_CLI.setObjectName(u"ref_CLI")
        self.ref_CLI.setGeometry(QRect(20, 40, 181, 31))
        self.ref_CLI.setFont(font4)
        self.ref_CLI.setCursor(QCursor(Qt.PointingHandCursor))
        self.ref_CLI.setTextFormat(Qt.RichText)
        self.ref_CLI.setOpenExternalLinks(True)
        self.ref_DHCP = QLabel(self.groupBox_ref)
        self.ref_DHCP.setObjectName(u"ref_DHCP")
        self.ref_DHCP.setGeometry(QRect(610, 30, 151, 31))
        self.ref_DHCP.setFont(font4)
        self.ref_DHCP.setCursor(QCursor(Qt.PointingHandCursor))
        self.ref_DHCP.setTextFormat(Qt.RichText)
        self.ref_DHCP.setOpenExternalLinks(True)
        self.ref_ARP = QLabel(self.groupBox_ref)
        self.ref_ARP.setObjectName(u"ref_ARP")
        self.ref_ARP.setGeometry(QRect(960, 30, 151, 31))
        self.ref_ARP.setFont(font4)
        self.ref_ARP.setCursor(QCursor(Qt.PointingHandCursor))
        self.ref_ARP.setTextFormat(Qt.RichText)
        self.ref_ARP.setOpenExternalLinks(True)
        self.label_2 = QLabel(self.centralwidget)
        self.label_2.setObjectName(u"label_2")
        self.label_2.setGeometry(QRect(210, 70, 1041, 20))
        self.label_2.setFont(font)
        self.pushButton_Start = QPushButton(self.centralwidget)
        self.pushButton_Start.setObjectName(u"pushButton_Start")
        self.pushButton_Start.setGeometry(QRect(1050, 30, 93, 28))
        self.pushButton_Stop = QPushButton(self.centralwidget)
        self.pushButton_Stop.setObjectName(u"pushButton_Stop")
        self.pushButton_Stop.setGeometry(QRect(1160, 30, 93, 28))
        self.pushButton_Clear = QPushButton(self.centralwidget)
        self.pushButton_Clear.setObjectName(u"pushButton_Clear")
        self.pushButton_Clear.setGeometry(QRect(1160, 70, 93, 28))
        MainWindow.setCentralWidget(self.centralwidget)
        self.statusbar = QStatusBar(MainWindow)
        self.statusbar.setObjectName(u"statusbar")
        MainWindow.setStatusBar(self.statusbar)

        self.retranslateUi(MainWindow)

        QMetaObject.connectSlotsByName(MainWindow)
    # setupUi

    #helper Function to the Links
    def _set_ref_link(self, label, text, url):
        translated_text = QCoreApplication.translate("MainWindow", text)
        label.setText(
            f'<a href="{url}" style="color:#0000ff; text-decoration: underline;">'
            f'{translated_text}</a>'
        )
        

    def retranslateUi(self, MainWindow):
        MainWindow.setWindowTitle(QCoreApplication.translate("MainWindow", u"MainWindow", None))
        self.groupBox_filters.setTitle("")
        self.label_1.setText(QCoreApplication.translate("MainWindow", u"FILTER", None))
        self.checkBox_TCP.setText(QCoreApplication.translate("MainWindow", u"TCP", None))
        self.checkBox_UDP.setText(QCoreApplication.translate("MainWindow", u"UDP", None))
        self.checkBox_DNS.setText(QCoreApplication.translate("MainWindow", u"DNS", None))
        self.label.setText(QCoreApplication.translate("MainWindow", u"Generate Traffic", None))
        self.pushButton_PING.setText(QCoreApplication.translate("MainWindow", u"PING", None))
        self.pushButton_ARP.setText(QCoreApplication.translate("MainWindow", u"ARP", None))
        self.pushButton_DHCP.setText(QCoreApplication.translate("MainWindow", u"DHCP", None))
        self.pushButton_CLI.setText(QCoreApplication.translate("MainWindow", u"Open CLI", None))
        self.checkBox_DHCP.setText(QCoreApplication.translate("MainWindow", u"DHCP", None))
        self.checkBox_ARP.setText(QCoreApplication.translate("MainWindow", u"ARP", None))
        self.checkBox_ICMP.setText(QCoreApplication.translate("MainWindow", u"ICMP", None))
        ___qtablewidgetitem = self.tableWidget.horizontalHeaderItem(0)
        ___qtablewidgetitem.setText(QCoreApplication.translate("MainWindow", u"Time", None));
        ___qtablewidgetitem1 = self.tableWidget.horizontalHeaderItem(1)
        ___qtablewidgetitem1.setText(QCoreApplication.translate("MainWindow", u"Protocol", None));
        ___qtablewidgetitem2 = self.tableWidget.horizontalHeaderItem(2)
        ___qtablewidgetitem2.setText(QCoreApplication.translate("MainWindow", u"Source", None));
        ___qtablewidgetitem3 = self.tableWidget.horizontalHeaderItem(3)
        ___qtablewidgetitem3.setText(QCoreApplication.translate("MainWindow", u"Destination", None));
        ___qtablewidgetitem4 = self.tableWidget.horizontalHeaderItem(4)
        ___qtablewidgetitem4.setText(QCoreApplication.translate("MainWindow", u"Flag", None));
        ___qtablewidgetitem5 = self.tableWidget.horizontalHeaderItem(5)
        ___qtablewidgetitem5.setText(QCoreApplication.translate("MainWindow", u"Message Summary", None));
        self.groupBox_ref.setTitle(QCoreApplication.translate("MainWindow", u"See how this protocols work", None))

        #calling Helper
        self._set_ref_link(self.ref_MAIN, *Links["MAIN"])
        self._set_ref_link(self.ref_DNS,  *Links["DNS"])
        self._set_ref_link(self.ref_TCP,  *Links["TCP"])
        self._set_ref_link(self.ref_PING, *Links["PING"])
        self._set_ref_link(self.ref_CLI,  *Links["CLI"])
        self._set_ref_link(self.ref_DHCP, *Links["DHCP"])
        self._set_ref_link(self.ref_ARP,  *Links["ARP"])
        
        self.label_2.setText(QCoreApplication.translate("MainWindow", u"<html><head/><body><p align=\"center\">Traffic Visualization Panel</p></body></html>", None))
        self.pushButton_Start.setText(QCoreApplication.translate("MainWindow", u"Start Capture", None))
        self.pushButton_Stop.setText(QCoreApplication.translate("MainWindow", u"Stop Capture", None))
        self.pushButton_Clear.setText(QCoreApplication.translate("MainWindow", u"Clear Table", None))
    # retranslateUi

