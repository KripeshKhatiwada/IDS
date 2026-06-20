from scapy.all import sniff, conf
from config import debug_print


def start_sniffing(callback, iface=None, bpf_filter=None):
    """
    Starts capturing packets and calls `callback(packet)` for each one.

    iface: interface(s) to capture on. If None, defaults to the machine's
           main route interface PLUS "lo". This matters because traffic
           destined to one of your own IPs (e.g. scanning yourself) gets
           routed through the loopback interface, not your real NIC — so
           without "lo" included, self-targeted traffic is invisible here.
    bpf_filter: optional BPF filter string, e.g. "ip or arp", to cut down on
                IPv6/mDNS/etc noise while you're testing rules. Leave None
                to see everything.
    """
    if iface is None:
        iface = [conf.iface, "lo"]

    debug_print(f"[sniffer] starting (iface={iface}, filter={bpf_filter or 'none'})")

    def wrapper(packet):
        try:
            callback(packet)
        except Exception as e:
            # A bad packet or rule bug should never crash the whole sniffer.
            print(f"[sniffer] error handling packet: {e}")

    sniff(prn=wrapper, store=0, iface=iface, filter=bpf_filter)