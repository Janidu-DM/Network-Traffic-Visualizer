from scapy.all import sniff, Ether, IP, TCP, UDP, ICMP
import sys

# CHANGE THIS to your interface name from Step 1
INTERFACE = "enp0s3" 

def packet_callback(packet):
    """
    This function runs every time a packet is captured.
    """
    # We only care about IP packets for this assignment
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto_type = "Other"
        info = "General Traffic"

        # Determine Protocol (Layer 4)
        if packet.haslayer(TCP):
            proto_type = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            # We will add Flag analysis here in Step 3
            flags = packet[TCP].flags
            educational_note = ""
        
            if flags == 0x02: # SYN flag
                educational_note = "[SYN] Attempting to establish connection (Handshake Step 1)"
            elif flags == 0x12: # SYN-ACK flag
                educational_note = "[SYN-ACK] Server accepted connection (Handshake Step 2)"
            elif flags == 0x10: # ACK flag
                educational_note = "[ACK] Acknowledge receipt of data"
            elif flags == 0x18: # PSH-ACK
                educational_note = "[PSH-ACK] Pushing data (Web loading, File transfer)"
            elif flags == 0x11:
                educational_note = "[FIN-ACK] Closing connection"
            elif flags == 0x01 : # FIN 
                educational_note = "[FIN] Closing connection"
            elif flags == 0x04: #RST
                educational_note = "[RST] Immediate termination or abruption of TCP connection"
            elif flags == 0x14: #RST-ACK
                educational_note = "[RST-ACK] Forcefully close the connection when the packet is out-of-state or invalid"
            else:
                educational_note = f"{flags} UnIdentified Flag"
            
        
            info = f"Port {src_port} -> {dst_port} \n Flag Details : {educational_note}"
            
            
        elif packet.haslayer(UDP):
            proto_type = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            info = f"Port {src_port} -> {dst_port}"
            
        elif packet.haslayer(ICMP):
            proto_type = "ICMP"
            info = "Echo Request/Reply (Ping)"

        print(f"[{proto_type}] {src_ip} -> {dst_ip} | {info}")

def start_sniffing():
    print(f"[*] Starting capture on {INTERFACE}...")
    print("[*] Press Ctrl+C to stop.")
    # store=0 prevents memory leaks (crucial for Sec 3.4 performance analysis)
    sniff(iface=INTERFACE, prn=packet_callback, store=0)

if __name__ == "__main__":
    start_sniffing()