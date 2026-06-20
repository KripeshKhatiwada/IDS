from scapy.layers.inet import IP, TCP
from collections import defaultdict
import time

ip_tracker = defaultdict(list)

def check_rules(packet):

    print("⚙️ RULE ENGINE EXECUTING")

    # FORCE TEST (REMOVE LATER)
    if packet.haslayer(IP):
        print("✔ IP layer detected")

    if packet.haslayer(TCP):
        print("✔ TCP layer detected")

    # TEMP ALWAYS TRIGGER (DEBUG ONLY)
    return "TEST ALERT: PIPELINE WORKS"