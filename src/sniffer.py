from scapy.all import sniff

def start_sniffing(callback):
    print("🔥 SNIFFER STARTED - CALLBACK =", callback)

    def wrapper(packet):
        print("📡 CALLBACK TRIGGERED")
        callback(packet)

    sniff(prn=wrapper, store=0)