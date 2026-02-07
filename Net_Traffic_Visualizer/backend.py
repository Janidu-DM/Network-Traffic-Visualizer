from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP
import datetime

class PacketSniffer:
    """
    Parses raw packets into dictionaries.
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

            # TCP
            if packet.haslayer(TCP):
                packet_data["protocol"] = "TCP"
                flags = packet[TCP].flags
                packet_data["flag"] = str(flags)
                
                if flags.S and not flags.A:
                    packet_data["summary"] = "[SYN] Attempting to establish connection"
                elif flags.S and flags.A:
                    packet_data["summary"] = "[SYN-ACK] Server accepted connection"
                elif flags.A:
                    packet_data["summary"] = "[ACK] Acknowledgment"
                elif flags.F:
                    packet_data["summary"] = "[FIN] Closing connection"
                elif flags.R:
                    packet_data["summary"] = "[RST] Connection reset"
                else:
                    packet_data["summary"] = f"TCP Data (Port {packet[TCP].dport})"

            # UDP
            elif packet.haslayer(UDP):
                packet_data["protocol"] = "UDP"
                if packet[UDP].sport in [67, 68] or packet[UDP].dport in [67, 68]:
                    packet_data["protocol"] = "DHCP"
                    packet_data["summary"] = "IP Assignment Negotiation"
                elif packet[UDP].sport == 53 or packet[UDP].dport == 53:
                    packet_data["protocol"] = "DNS"
                    packet_data["summary"] = "Domain Name Resolution"
                else:
                    packet_data["summary"] = f"UDP Data (Port {packet[UDP].dport})"

            # ICMP
            elif packet.haslayer(ICMP):
                packet_data["protocol"] = "ICMP"
                if packet[ICMP].type == 8:
                    packet_data["flag"] = "Echo Req"
                    packet_data["summary"] = "Ping Request"
                elif packet[ICMP].type == 0:
                    packet_data["flag"] = "Echo Rep"
                    packet_data["summary"] = "Ping Reply"

            return packet_data

        return None