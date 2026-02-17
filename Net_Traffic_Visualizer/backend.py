from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, DHCP, BOOTP
import datetime , time

class PacketSniffer:
    """
    Parses raw packets into dictionaries with enhanced educational summaries.
    """
    def __init__(self):
        pass

    def parse_packet(self, packet):
        capture_time = time.time()
        packet_data = {
            "capture_time":capture_time,
            "time": datetime.datetime.now().strftime("%H:%M:%S"),
            "protocol": "Other",
            "src": "Unknown",
            "dst": "Unknown",
            "flag": "-",
            "summary": "..."
        }

        # ---------------------------------------------------------
        # LAYER 2: ARP (Address Resolution Protocol)
        # ---------------------------------------------------------
        if packet.haslayer(ARP):
            packet_data["protocol"] = "ARP"
            packet_data["src"] = packet[ARP].psrc
            packet_data["dst"] = packet[ARP].pdst
            
            if packet[ARP].op == 1:
                packet_data["flag"] = "Request"
                packet_data["summary"] = f"Who has {packet[ARP].pdst}? (Broadcast to find MAC address)"
            elif packet[ARP].op == 2:
                packet_data["flag"] = "Reply"
                packet_data["summary"] = f"{packet[ARP].psrc} is at {packet[ARP].hwsrc} (MAC address found)"
            return packet_data

        # ---------------------------------------------------------
        # LAYER 3: IP (Internet Protocol)
        # ---------------------------------------------------------
        if packet.haslayer(IP):
            packet_data["src"] = packet[IP].src
            packet_data["dst"] = packet[IP].dst
            packet_data["protocol"] = "IP"

            # -----------------------------------------------------
            # LAYER 4: TCP (Transmission Control Protocol)
            # -----------------------------------------------------
            if packet.haslayer(TCP):
                packet_data["protocol"] = "TCP" # Default, usually overwritten below
                flags = packet[TCP].flags
                packet_data["flag"] = str(flags)
                
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport

                # 1. Identify Application Protocol based on Ports
                app_proto = ""
                if src_port == 80 or dst_port == 80:
                    app_proto = "HTTP"
                    packet_data["protocol"] = "HTTP"
                elif src_port == 443 or dst_port == 443:
                    app_proto = "HTTPS"
                    packet_data["protocol"] = "HTTPS"
                elif src_port == 22 or dst_port == 22:
                    app_proto = "SSH"
                    packet_data["protocol"] = "SSH"
                elif src_port == 21 or dst_port == 21:
                    app_proto = "FTP"
                    packet_data["protocol"] = "FTP"

                # 2. Analyze TCP Flags for Educational Context
                prefix = f"[{app_proto}] " if app_proto else ""

                # SYN (Handshake Step 1)
                if flags.S and not flags.A:
                    packet_data["summary"] = f"{prefix}SYN: Client asking to connect (Handshake Step 1/3)"
                
                # SYN-ACK (Handshake Step 2)
                elif flags.S and flags.A:
                    packet_data["summary"] = f"{prefix}SYN-ACK: Server accepts connection (Handshake Step 2/3)"
                
                # ACK (Handshake Step 3 OR Data Acknowledgment)
                elif flags.A and not flags.P and not flags.F and not flags.R:
                    packet_data["summary"] = f"{prefix}ACK: Connection established or Data received"

                # PSH-ACK (Data Transfer)
                elif flags.P and flags.A:
                    # Special handling for HTTP Payload
                    if app_proto == "HTTP" and packet.haslayer("Raw"):
                        try:
                            payload = bytes(packet["Raw"].load).decode('utf-8', errors='ignore')
                            first_line = payload.split('\r\n')[0]
                            # Detect GET/POST/HTTP responses
                            if any(k in first_line for k in ["GET", "POST", "HTTP/"]):
                                packet_data["summary"] = f"Request/Response: {first_line[:45]}"
                            else:
                                packet_data["summary"] = f"{prefix}Transmitting Web Data"
                        except:
                            packet_data["summary"] = f"{prefix}Transmitting Web Data"
                    elif app_proto == "HTTPS":
                        packet_data["summary"] = f"{prefix}Transmitting Encrypted Data (Cannot read payload)"
                    else:
                        packet_data["summary"] = f"{prefix}Pushing Data (PSH-ACK)"

                # FIN (Teardown)
                elif flags.F:
                    packet_data["summary"] = f"{prefix}FIN: Requesting to close connection gracefully"
                
                # RST (Reset)
                elif flags.R:
                    packet_data["summary"] = f"{prefix}RST: Connection reset immediately (Error/Block)"
                
                else:
                     packet_data["summary"] = f"{prefix}TCP Control Flag: {flags}"

            # -----------------------------------------------------
            # LAYER 4: UDP (User Datagram Protocol)
            # -----------------------------------------------------
            # -----------------------------------------------------
            # LAYER 4: UDP (User Datagram Protocol)
            # -----------------------------------------------------
            elif packet.haslayer(UDP):
                packet_data["protocol"] = "UDP"
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                
                # --- DHCP ANALYSIS (The DORA Process) ---
                if packet.haslayer(DHCP):
                    packet_data["protocol"] = "DHCP"
                    
                    # 1. Extract Message Type from Options
                    # Scapy stores options as a list of tuples: [('message-type', 1), ('end')]
                    dhcp_options = packet[DHCP].options
                    msg_type = "Unknown"
                    
                    # Loop through options to find the message type
                    for opt in dhcp_options:
                        if isinstance(opt, tuple) and opt[0] == 'message-type':
                            msg_type = opt[1] # Integer: 1, 2, 3, 5, etc.
                            break

                    # 2. Extract The IP being discussed (if available)
                    # 'yiaddr' in the BOOTP layer is "Your (Client) IP Address"
                    offered_ip = packet[BOOTP].yiaddr if packet.haslayer(BOOTP) else "0.0.0.0"

                    # 3. Map to DORA Process
                    if msg_type == 1:
                        packet_data["flag"] = "Discover"
                        packet_data["summary"] = "DHCP Discover: Client broadcasting 'Is there a DHCP server?'"
                    
                    elif msg_type == 2:
                        packet_data["flag"] = "Offer"
                        packet_data["summary"] = f"DHCP Offer: Server offering IP {offered_ip}"
                    
                    elif msg_type == 3:
                        packet_data["flag"] = "Request"
                        packet_data["summary"] = f"DHCP Request: Client requesting to take that IP"
                    
                    elif msg_type == 5:
                        packet_data["flag"] = "ACK"
                        packet_data["summary"] = f"DHCP Ack: IP {offered_ip} successfully assigned!"
                    
                    elif msg_type == 6:
                        packet_data["flag"] = "NAK"
                        packet_data["summary"] = "DHCP NAK: Server refused the request (IP taken/expired)"
                    
                    elif msg_type == 7:
                        packet_data["flag"] = "Release"
                        packet_data["summary"] = "DHCP Release: Client giving up IP address"
                    
                    else:
                        packet_data["summary"] = f"DHCP Control Message (Type {msg_type})"

                # --- mDNS (Multicast DNS) ---
                elif src_port == 5353 or dst_port == 5353:
                    packet_data["protocol"] = "mDNS"
                    packet_data["summary"] = "mDNS: Local Device Discovery (Bonjour/Avahi)"

                # --- DNS ANALYSIS ---
                elif src_port == 53 or dst_port == 53:
                    packet_data["protocol"] = "DNS"
                    if packet.haslayer("DNSQR"):
                        try:
                            qname = packet["DNSQR"].qname.decode('utf-8')
                            packet_data["summary"] = f"DNS Query: Who is {qname}?"
                        except:
                            packet_data["summary"] = "DNS Query"
                    elif packet.haslayer("DNSRR"):
                         packet_data["summary"] = "DNS Answer: IP Address Found"
                    else:
                         packet_data["summary"] = "DNS Resolution Traffic"
                
                # --- NTP ANALYSIS ---
                elif src_port == 123 or dst_port == 123:
                    packet_data["protocol"] = "NTP"
                    packet_data["summary"] = "NTP: Syncing Time with Server"
                
                else:
                    packet_data["summary"] = f"UDP Data (Port {src_port} -> {dst_port})"

            # -----------------------------------------------------
            # LAYER 3: ICMP (Ping/Control)
            # -----------------------------------------------------
            elif packet.haslayer(ICMP):
                packet_data["protocol"] = "ICMP"
                type_val = packet[ICMP].type
                code_val = packet[ICMP].code

                if type_val == 8:
                    packet_data["flag"] = "Echo Req"
                    packet_data["summary"] = "Ping Request: Are you online?"
                elif type_val == 0:
                    packet_data["flag"] = "Echo Rep"
                    packet_data["summary"] = "Ping Reply: Yes, I am online."
                elif type_val == 3:
                    packet_data["flag"] = "Unreachable"
                    packet_data["summary"] = f"Destination Unreachable (Code {code_val})"
                else:
                    packet_data["summary"] = f"ICMP Control Message (Type {type_val})"

            return packet_data

        return None