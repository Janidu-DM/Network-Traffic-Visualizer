# backend.py
from scapy.all import IP, TCP, UDP, ICMP, ARP
import datetime

class PacketSniffer:
    """
    Parses raw packets into dictionaries. 
    Does NOT contain Qt code. Pure Python logic.
    """
    def __init__(self):
        pass

    def parse_packet(self, packet):
        packet_data = {
            "time": datetime.datetime.now().strftime("%H:%M:%S"),
            "protocol": "Other",
            "src": "Unknown",
            "dst": "Unknown",
            "flag": "-",
            "summary": "..."
        }

        # LAYER 2: ARP
        if packet.haslayer(ARP):
            packet_data["protocol"] = "ARP"
            packet_data["src"] = packet[ARP].psrc
            packet_data["dst"] = packet[ARP].pdst
            if packet[ARP].op == 1:
                packet_data["flag"] = "Request"
                packet_data["summary"] = f"Who has {packet[ARP].pdst}? Tell {packet[ARP].psrc}"
            elif packet[ARP].op == 2:
                packet_data["flag"] = "Reply"
                packet_data["summary"] = f"{packet[ARP].psrc} is at {packet[ARP].hwsrc}"
            return packet_data

        # LAYER 3: IP
        if packet.haslayer(IP):
            packet_data["src"] = packet[IP].src
            packet_data["dst"] = packet[IP].dst
            packet_data["protocol"] = "IP"

            if packet.haslayer(TCP):
                packet_data["protocol"] = "TCP"
                packet_data["flag"] = str(packet[TCP].flags)
                # (Add your TCP flag logic here if needed)
                packet_data["summary"] = f"TCP Port {packet[TCP].sport} -> {packet[TCP].dport}"
            
            elif packet.haslayer(UDP):
                packet_data["protocol"] = "UDP"
                packet_data["summary"] = f"UDP Port {packet[UDP].sport} -> {packet[UDP].dport}"
                # Detect DNS/DHCP
                if 53 in [packet[UDP].sport, packet[UDP].dport]:
                    packet_data["protocol"] = "DNS"
                    packet_data["summary"] = "DNS Resolution"
                if 67 in [packet[UDP].sport, packet[UDP].dport]:
                    packet_data["protocol"] = "DHCP"
                    packet_data["summary"] = "DHCP Request/Reply"

            elif packet.haslayer(ICMP):
                packet_data["protocol"] = "ICMP"
                packet_data["flag"] = "Echo"
                packet_data["summary"] = "Ping Request/Reply"

            return packet_data
        
        return None