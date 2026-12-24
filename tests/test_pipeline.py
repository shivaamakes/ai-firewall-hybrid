"""End-to-end tests with synthetic traffic (no root, no network). Run:  python -m unittest discover -s tests -v"""
import os
import sys
import tempfile
import unittest
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import nft_utils                                  # noqa: E402
import synthetic_traffic as S                     # noqa: E402
from flow_table import FlowTable, Pkt             # noqa: E402

_fw = None


def firewall():
    global _fw
    if _fw is None:
        from deploy_firewall import DeployedAIFirewall
        _fw = DeployedAIFirewall()
    return _fw


def flows(pk):
    out = []
    ft = FlowTable(out.append)
    for p in S.sort_packets(pk):
        ft.add_packet(p)
    ft.flush()
    return out


class InTmp(unittest.TestCase):
    def setUp(self):
        self._old = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        os.chdir(self._tmp.name)
        nft_utils._local_cache.update(t=1e18, ips={"192.168.1.10", "192.168.1.50"})   # pretend these are our IPs

    def tearDown(self):
        os.chdir(self._old)
        self._tmp.cleanup()

    def run_sensor(self, pk):
        from packet_sniffer import Sensor
        from response_policy import ResponsePolicy
        s = Sensor(firewall(), ResponsePolicy(enforce=True), "log.csv", None, verbose=False)
        for p in S.sort_packets(pk):
            s.feed(p)
        rows = s.tick(final=True)
        return s, rows


class TestFlowTable(unittest.TestCase):
    def one(self, pk):
        r = flows(pk)
        self.assertEqual(len(r), 1, r)
        return r[0]

    def test_normal_http_is_SF_with_bytes(self):
        r = self.one(S.tcp_session(0, "10.0.0.2", "10.0.0.3", 80, req=300, resp=4000))
        self.assertEqual((r["flag"], r["service_group"], r["src_bytes"], r["dst_bytes"]), ("SF", "web", 300, 4000))

    def test_trailing_ack_does_not_create_OTH_flow(self):
        r = flows(S.tcp_session(0, "10.0.0.2", "10.0.0.3", 443))
        self.assertEqual([x["flag"] for x in r], ["SF"])

    def test_unanswered_syn_is_S0(self):
        self.assertEqual(self.one([Pkt(0, "1.1.1.1", "10.0.0.3", 5000, 80, "tcp", "S")])["flag"], "S0")

    def test_rejected_syn_is_REJ(self):
        r = self.one([Pkt(0, "1.1.1.1", "10.0.0.3", 5000, 81, "tcp", "S"), Pkt(0.001, "10.0.0.3", "1.1.1.1", 81, 5000, "tcp", "RA")])
        self.assertEqual(r["flag"], "REJ")

    def test_originator_reset_is_RSTO(self):
        c, s, sp = "10.0.0.2", "10.0.0.3", 40000
        pk = [Pkt(0, c, s, sp, 80, "tcp", "S"), Pkt(0.01, s, c, 80, sp, "tcp", "SA"), Pkt(0.02, c, s, sp, 80, "tcp", "A"),
              Pkt(0.03, s, c, 80, sp, "tcp", "PA", 100), Pkt(0.1, c, s, sp, 80, "tcp", "R")]
        self.assertEqual(self.one(pk)["flag"], "RSTO")

    def test_syn_flood_window_features(self):
        r = flows(S.syn_flood(0, "10.0.0.3", rate=500, seconds=2))
        last = r[-1]
        self.assertEqual(last["flag"], "S0")
        self.assertGreater(last["count"], 100)
        self.assertGreater(last["serror_rate"], 0.9)

    def test_ping_each_echo_is_own_connection(self):
        self.assertEqual(len(flows(S.ping_flood(0, "10.0.0.3", rate=100, seconds=1))), 100)


class TestAIDecisions(unittest.TestCase):
    def test_benign_browsing_is_mostly_allowed(self):
        c = Counter(r["decision"] for r in firewall().analyze_batch(flows(S.benign_browsing(seconds=300))))
        self.assertGreaterEqual(c["ALLOW"] / sum(c.values()), 0.95, c)
        self.assertEqual(c["BLOCK"], 0, c)

    def test_attacks_are_flagged(self):
        v = "192.168.1.10"
        for name, pk in {"syn": S.syn_flood(0, v), "scan": S.port_scan(0, v), "ping": S.ping_flood(0, v), "udp": S.udp_flood(0, v)}.items():
            c = Counter(r["decision"] for r in firewall().analyze_batch(flows(pk)))
            self.assertGreaterEqual(1 - c["ALLOW"] / sum(c.values()), 0.7, (name, c))


class TestSensorPolicy(InTmp):
    def blocked_sources(self, rows):
        return {r["src_ip"] for r in rows if r["action"] == "block"}

    def test_each_attack_source_is_blocked(self):
        v = "192.168.1.10"
        for atk, pk in {"198.51.100.9": S.syn_flood(0, v), "198.51.100.20": S.port_scan(0, v),
                        "198.51.100.30": S.ping_flood(0, v), "198.51.100.40": S.udp_flood(0, v)}.items():
            _, rows = self.run_sensor(pk)
            self.assertIn(atk, self.blocked_sources(rows), atk)

    def test_benign_clients_never_blocked_during_attack(self):
        v = "192.168.1.10"
        _, rows = self.run_sensor(S.benign_server_traffic(seconds=60, server=v) + S.syn_flood(20, v))
        blocked = self.blocked_sources(rows)
        self.assertIn("198.51.100.9", blocked)
        self.assertFalse([b for b in blocked if b.startswith("203.0.113.")], blocked)

    def test_own_traffic_is_never_blocked(self):
        _, rows = self.run_sensor(S.syn_flood(0, "8.8.8.8", attacker="192.168.1.50"))   # outbound from us
        self.assertEqual(self.blocked_sources(rows), set())
        self.assertEqual(nft_utils.list_blocked_ips(), set())

    def test_block_is_written_with_expiry(self):
        self.run_sensor(S.syn_flood(0, "192.168.1.10"))
        self.assertIn("198.51.100.9", nft_utils.list_blocked_ips())
        self.assertTrue(open("blocked_ips.txt").read().strip().split(",")[1] != "0")


class TestPcapReplay(InTmp):
    def test_scapy_roundtrip(self):
        from scapy.all import IP, TCP, UDP, ICMP, Ether, wrpcap
        pk = []
        for p in S.sort_packets(S.port_scan(0, "192.168.1.10", ports=range(1, 150))):
            ip = IP(src=p.src, dst=p.dst)
            sp = Ether() / ip / TCP(sport=p.sport, dport=p.dport, flags=p.flags)
            sp.time = 1000 + p.ts
            pk.append(sp)
        wrpcap("t.pcap", pk)
        from packet_sniffer import Sensor
        from response_policy import ResponsePolicy
        s = Sensor(firewall(), ResponsePolicy(enforce=True), "log.csv", None, verbose=False)
        n = s.run_pcap("t.pcap")
        self.assertEqual(n, 298)
        self.assertIn("198.51.100.20", nft_utils.list_blocked_ips())


class TestNftUtils(InTmp):
    def test_rejects_bad_and_protected_ips(self):
        for bad in ("1.2.3.4; drop", "127.0.0.1", "192.168.1.10", "224.0.0.1", "::1", "abc"):
            self.assertFalse(nft_utils.block_ip(bad), bad)
        self.assertTrue(nft_utils.block_ip("8.8.4.4", 30))
        self.assertFalse(nft_utils.block_ip("8.8.4.4"))
        self.assertTrue(nft_utils.unblock_ip("8.8.4.4"))

    def test_whitelist_wins(self):
        nft_utils.whitelist_ip("203.0.113.0/24")
        self.assertFalse(nft_utils.block_ip("203.0.113.77"))


if __name__ == "__main__":
    unittest.main()
