import random
import time

protocols = ["TCP", "UDP", "DNS", "ARP", "DHCP"]

def generate_packet():
    return {
        "time": time.strftime("%H:%M:%S"),
        "protocol": random.choice(protocols),
        "src": f"192.168.1.{random.randint(2,254)}",
        "dst": f"192.168.1.{random.randint(2,254)}",
        "flag": random.choice(["SYN", "ACK", "-", "REQ", "REP"]),
        "summary": "Mock packet for testing"
    }
