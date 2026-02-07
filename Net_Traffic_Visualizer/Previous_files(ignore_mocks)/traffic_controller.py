# traffic_controller.py
from PyQt5.QtCore import QThread, pyqtSignal
import time
import random
import scapy
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, DHCP  # type: ignore
import datetime

from PyQt5.QtCore import QObject, QTimer, pyqtSignal

class MockTrafficController(QObject):
    packet_signal = pyqtSignal(dict)

    def __init__(self):
        super().__init__()

        self.timer = QTimer()
        self.timer.timeout.connect(self.generate_packet)

    def start(self):
        self.timer.start(1000)  # 1 packet per second

    def stop(self):
        self.timer.stop()

    def generate_packet(self):
        protocols = ["TCP", "UDP", "DNS"]

        packet = {
            "time": datetime.datetime.now().strftime("%H:%M:%S"),
            "protocol": random.choice(protocols),
            "src": f"192.168.1.{random.randint(2, 254)}",
            "dst": f"192.168.1.{random.randint(2, 254)}",
            "flag": random.choice(["SYN", "ACK", "FIN", "-"]),
            "summary": "Mock packet generated"
        }

        self.packet_signal.emit(packet)


#class TrafficThread(QThread):
    #packet_signal = pyqtSignal(dict)

    #def __init__(self):
        #super().__init__()
        #self.running = True

    #def run(self):
        #sniff(prn=self.process_packet, store=False)

    #def process_packet(self, packet):

        #protocol = "OTHER"
        #src = "-"
        #dst = "-"
        #flag = "-"
        #summary = packet.summary()
        #if packet.haslayer(IP):
            #src = packet[IP].src
            #dst = packet[IP].dst

            #if packet.haslayer(TCP):
                #protocol = "TCP"
                #flag = str(packet[TCP].flags)

            #elif packet.haslayer(UDP):
                #if packet[UDP].dport == 53 or packet[UDP].sport == 53:
                    #protocol = "DNS"
                #else:
                    #protocol = "UDP"

            #elif packet.haslayer(ICMP):
                #protocol = "ICMP"

        #elif packet.haslayer(ARP):
            #protocol = "ARP"
            #src = packet[ARP].psrc
            #dst = packet[ARP].pdst

        #packet_data = {
            #"time": time.strftime("%H:%M:%S"),
            #"protocol": protocol,
            #"src": src,
            #"dst": dst,
            #"flag": flag,
            #"summary": summary
        #}

        #self.packet_callback(packet_data)


        #self.packet_signal.emit(packet_data)

   