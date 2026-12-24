"""Synthetic packet streams (benign + attacks) for testing the whole pipeline WITHOUT a network or root.
Produces lists of flow_table.Pkt. Used by tests/test_pipeline.py and `python replay_demo.py`.
"""
import random
from flow_table import Pkt

rnd = random.Random(7)


def tcp_session(t, client, server, dport, req=300, resp=4000, rtt=0.02, sport=None, close=True):
    sport = sport or rnd.randint(32768, 60999)
    p = [Pkt(t, client, server, sport, dport, "tcp", "S"),
         Pkt(t + rtt, server, client, dport, sport, "tcp", "SA"),
         Pkt(t + 2 * rtt, client, server, sport, dport, "tcp", "A"),
         Pkt(t + 3 * rtt, client, server, sport, dport, "tcp", "PA", req),
         Pkt(t + 5 * rtt, server, client, dport, sport, "tcp", "PA", resp),
         Pkt(t + 6 * rtt, client, server, sport, dport, "tcp", "A")]
    if close:
        p += [Pkt(t + 7 * rtt, client, server, sport, dport, "tcp", "FA"),
              Pkt(t + 8 * rtt, server, client, dport, sport, "tcp", "FA"),
              Pkt(t + 9 * rtt, client, server, sport, dport, "tcp", "A")]
    return p


def dns_query(t, client, resolver="192.168.1.1"):
    sport = rnd.randint(32768, 60999)
    return [Pkt(t, client, resolver, sport, 53, "udp", "", 40), Pkt(t + 0.015, resolver, client, 53, sport, "udp", "", 120)]


def benign_browsing(start=0.0, seconds=120, client="192.168.1.50"):
    """A person browsing: DNS lookups then HTTPS/HTTP sessions to a handful of servers."""
    pk, t = [], start
    servers = ["142.250.1.10", "151.101.1.5", "104.18.2.3", "93.184.216.34", "13.107.4.50"]
    while t < start + seconds:
        pk += dns_query(t, client)
        srv = rnd.choice(servers)
        for k in range(rnd.randint(1, 4)):
            pk += tcp_session(t + 0.05 + 0.1 * k, client, srv, rnd.choice([443, 443, 443, 80]),
                              rnd.randint(200, 900), rnd.randint(1000, 60000))
        t += rnd.uniform(1.0, 6.0)
    return pk


def benign_server_traffic(start=0.0, seconds=120, server="192.168.1.10"):
    """A small web/ssh server serving many different clients."""
    pk, t = [], start
    while t < start + seconds:
        c = f"203.0.113.{rnd.randint(2, 250)}"
        pk += tcp_session(t, c, server, rnd.choice([80, 443, 443, 443, 80, 80, 443, 80, 443, 22]), rnd.randint(200, 800), rnd.randint(500, 40000))
        t += rnd.uniform(0.3, 3.0)
    return pk


def syn_flood(start, victim, attacker="198.51.100.9", port=80, rate=500, seconds=3, spoof=False):
    pk, n = [], int(rate * seconds)
    for i in range(n):
        src = f"198.51.{rnd.randint(1, 250)}.{rnd.randint(1, 250)}" if spoof else attacker
        pk.append(Pkt(start + i / rate, src, victim, rnd.randint(1024, 65000), port, "tcp", "S"))
    return pk


def port_scan(start, victim, attacker="198.51.100.20", ports=range(1, 400), rate=100, rst=True):
    pk = []
    for i, port in enumerate(ports):
        t = start + i / rate
        sp = rnd.randint(40000, 60000)
        pk.append(Pkt(t, attacker, victim, sp, port, "tcp", "S"))
        if rst:
            pk.append(Pkt(t + 0.001, victim, attacker, port, sp, "tcp", "RA"))
    return pk


def ping_flood(start, victim, attacker="198.51.100.30", rate=300, seconds=3):
    pk = []
    for i in range(int(rate * seconds)):
        t = start + i / rate
        pk.append(Pkt(t, attacker, victim, 0, 0, "icmp", "", 1000, icmp_id=1, icmp_seq=i))
        pk.append(Pkt(t + 0.0005, victim, attacker, 0, 0, "icmp", "", 1000, icmp_id=1, icmp_seq=i))
    return pk


def udp_flood(start, victim, attacker="198.51.100.40", rate=400, seconds=3):
    return [Pkt(start + i / rate, attacker, victim, rnd.randint(1024, 65000), rnd.randint(1, 65000), "udp", "", 512)
            for i in range(int(rate * seconds))]


def sort_packets(pk):
    return sorted(pk, key=lambda p: p.ts)
