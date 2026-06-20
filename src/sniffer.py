from scapy.all import sniff
from config import debug_print


def start_sniffing(callback, iface=None, bpf_filter=None):
    """
    Starts capturing packets and calls `callback(packet)` for each one.

    iface: limit capture to one interface (None = all interfaces, fine for
           network_mode: host in Docker).
    bpf_filter: optional BPF filter string, e.g. "ip or arp", to cut down on
                IPv6/mDNS/etc noise while you're testing rules. Leave None
                to see everything.
    """
    debug_print(f"[sniffer] starting (iface={iface or 'all'}, filter={bpf_filter or 'none'})")

    def wrapper(packet):
        try:
            callback(packet)
        except Exception as e:
            
            print(f"[sniffer] error handling packet: {e}")

    sniff(prn=wrapper, store=0, iface=iface, filter=bpf_filter)