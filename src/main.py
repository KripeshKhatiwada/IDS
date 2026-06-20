from sniffer import start_sniffing
from detector import analyze_packet
from alert import send_alert
from config import debug_print, DEBUG


def process_packet(packet):
    debug_print("[main] packet received")

    result = analyze_packet(packet)

    if result:
        send_alert(result)
    else:
        debug_print("[main] no rule triggered")


if __name__ == "__main__":
    mode = "DEBUG (verbose)" if DEBUG else "RUNNING (quiet, alerts only)"
    print(f"IDS started — mode: {mode}")
    start_sniffing(process_packet)