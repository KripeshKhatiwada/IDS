from scapy.layers.inet import IP, TCP
from collections import defaultdict
import time

import config
from config import debug_print

# --- per-source state ---
_syn_tracker = defaultdict(list)                       # src_ip -> [timestamps]
_port_tracker = defaultdict(lambda: defaultdict(list))  # src_ip -> {dst_port: [timestamps]}


def _prune(timestamps, window, now):
    """Drop timestamps older than `window` seconds."""
    return [t for t in timestamps if now - t < window]


def check_rules(packet):
    """
    Returns a human-readable alert string if a rule matches, otherwise None.
    Returning None is the normal/expected case for most packets.
    """
    if not packet.haslayer(IP):
        debug_print("[rules] non-IP packet, skipping")
        return None

    src = packet[IP].src
    dst = packet[IP].dst

    if not packet.haslayer(TCP):
        debug_print(f"[rules] IP packet (non-TCP) {src} -> {dst}, skipping")
        return None

    tcp = packet[TCP]
    now = time.time()

    debug_print(f"[rules] TCP {src}:{tcp.sport} -> {dst}:{tcp.dport} flags={tcp.flags}")

    # --- Rule 1: SYN flood — many SYNs from one source in a short window ---
    if tcp.flags == "S":
        _syn_tracker[src] = _prune(_syn_tracker[src], config.SYN_WINDOW, now)
        _syn_tracker[src].append(now)

        if len(_syn_tracker[src]) > config.SYN_THRESHOLD:
            return (f"Possible SYN flood from {src} -> {dst}:{tcp.dport} "
                    f"({len(_syn_tracker[src])} SYNs in {config.SYN_WINDOW}s)")

    # --- Rule 2: Port scan — many distinct dest ports from one source ---
    port_map = _port_tracker[src]
    port_map[tcp.dport] = _prune(port_map[tcp.dport], config.PORT_SCAN_WINDOW, now)
    port_map[tcp.dport].append(now)

    recent_ports = {p for p, ts in port_map.items() if ts}
    if len(recent_ports) > config.PORT_SCAN_THRESHOLD:
        return (f"Possible port scan from {src} -> {dst} "
                f"({len(recent_ports)} distinct ports in {config.PORT_SCAN_WINDOW}s)")

    return None