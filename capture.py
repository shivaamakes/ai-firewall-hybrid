"""Packet sources -> flow_table.Pkt. Scapy is only imported here."""
from flow_table import Pkt

BPF_DEFAULT = "ip"
BPF_NO_LOOPBACK = "ip and not (src net 127.0.0.0/8 or dst net 127.0.0.0/8)"


def scapy_to_pkt(sp):
    """Convert a scapy packet to Pkt (None if not IPv4 TCP/UDP/ICMP)."""
    from scapy.all import IP, TCP, UDP, ICMP
    if IP not in sp:
        return None
    ip = sp[IP]
    frag = int(ip.frag or 0)
    if TCP in sp:
        t = sp[TCP]
        return Pkt(float(sp.time), ip.src, ip.dst, int(t.sport), int(t.dport), "tcp", str(t.flags),
                   len(t.payload), frag)
    if UDP in sp:
        u = sp[UDP]
        return Pkt(float(sp.time), ip.src, ip.dst, int(u.sport), int(u.dport), "udp", "", len(u.payload), frag)
    if ICMP in sp:
        c = sp[ICMP]
        is_echo = int(c.type) in (0, 8)
        return Pkt(float(sp.time), ip.src, ip.dst, 0, 0, "icmp", "", len(c.payload), frag,
                   int(getattr(c, "id", 0)) if is_echo else 0, int(getattr(c, "seq", 0)) if is_echo else 0)
    return None


def read_pcap(path):
    """Yield Pkt objects from a pcap/pcapng file (offline replay, no root needed)."""
    from scapy.all import PcapReader
    with PcapReader(path) as r:
        for sp in r:
            p = scapy_to_pkt(sp)
            if p is not None:
                yield p
