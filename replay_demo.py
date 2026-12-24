"""Run synthetic benign + attack traffic through the real pipeline and print what the firewall decides.
No root, no network, nothing is enforced.   python replay_demo.py"""
import collections
import os
import tempfile

import synthetic_traffic as S
from deploy_firewall import DeployedAIFirewall
from packet_sniffer import Sensor
from response_policy import ResponsePolicy

VICTIM = "192.168.1.10"
SCENARIOS = {
    "benign web browsing": lambda: S.benign_browsing(seconds=120),
    "SYN flood": lambda: S.syn_flood(0, VICTIM),
    "port scan (400 ports)": lambda: S.port_scan(0, VICTIM, ports=range(1, 400)),
    "ICMP ping flood": lambda: S.ping_flood(0, VICTIM),
    "UDP flood": lambda: S.udp_flood(0, VICTIM),
}

if __name__ == "__main__":
    fw = DeployedAIFirewall()
    print(f"{'scenario':24s} {'flows':>6s}  ALLOW  QUARANTINE  BLOCK   sources that would be blocked")
    for name, make in SCENARIOS.items():
        log = os.path.join(tempfile.mkdtemp(), "log.csv")
        sensor = Sensor(fw, ResponsePolicy(enforce=False, enforce_inbound_only=False), log, None, verbose=False)
        for p in S.sort_packets(make()):
            sensor.feed(p)
        rows = sensor.tick(final=True)
        blocked = sorted({r["src_ip"] for r in rows if r["action"] == "block"})
        c = sensor.counts
        print(f"{name:24s} {sum(c.values()):6d}  {c['ALLOW']:5d}  {c['QUARANTINE']:10d}  {c['BLOCK']:5d}   {', '.join(blocked) or '-'}")
