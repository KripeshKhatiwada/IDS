from sniffer import start_sniffing
from detector import analyze_packet
from alert import send_alert

print("🔥 IDS STARTED - NEW CODE LOADED")

def process_packet(packet):
    print("\n📦 PACKET RECEIVED")

    result = analyze_packet(packet)

    print("🔍 ANALYZE RESULT:", result)

    # DEBUG MODE: always send something if pipeline works
    if result:
        send_alert(result)
    else:
        print("❌ No rule triggered")

if __name__ == "__main__":
    start_sniffing(process_packet)