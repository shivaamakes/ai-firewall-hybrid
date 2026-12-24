"""Live sensor (v2): packets -> flows -> AI -> policy -> nftables / log / alerts.

    sudo -E $(which python) packet_sniffer.py                 # live capture on all interfaces
    sudo -E $(which python) packet_sniffer.py --iface eth0
    python packet_sniffer.py --pcap sample.pcap --dry-run     # offline replay, no root, nothing enforced
    python packet_sniffer.py --dry-run                        # live capture, log only (needs capture rights)

Nothing runs on import any more (v1 started sniffing as soon as the file was imported).
"""
import argparse
import csv
import os
import threading
import time

from capture import BPF_DEFAULT, BPF_NO_LOOPBACK, read_pcap, scapy_to_pkt
from flow_table import FlowTable
from response_policy import ResponsePolicy, label_flow

LOG_FILE = "firewall_logs.csv"
LOG_FIELDS = ["timestamp", "src_ip", "dst_ip", "protocol", "src_port", "dst_port", "service", "flag",
              "duration", "packets", "src_bytes", "dst_bytes", "decision", "confidence", "anomaly_ratio",
              "action", "blocked", "reason", "event_label"]


def ensure_log_header(path=LOG_FILE):
    """If an old-schema log exists, rotate it to .old and start fresh."""
    if os.path.exists(path) and os.path.getsize(path) > 0:
        with open(path) as f:
            if f.readline().strip().split(",") == LOG_FIELDS:
                return
        os.replace(path, path + ".old")
    with open(path, "w", newline="") as f:
        csv.writer(f).writerow(LOG_FIELDS)


class Sensor:
    def __init__(self, firewall, policy, log_file=LOG_FILE, alert_manager=None, verbose=True):
        self.fw, self.policy, self.log_file, self.alerts, self.verbose = firewall, policy, log_file, alert_manager, verbose
        self.pending = []
        self.lock = threading.Lock()
        self.table = FlowTable(self.pending.append)
        self.counts = {"ALLOW": 0, "QUARANTINE": 0, "BLOCK": 0}
        ensure_log_header(log_file)

    def feed(self, pkt):
        with self.lock:
            self.table.add_packet(pkt)

    def tick(self, now=None, final=False):
        """Expire idle flows, score completed flows in one batch, enforce, log."""
        with self.lock:
            if final:
                self.table.flush()
            else:
                self.table.expire(now if now is not None else time.time())
            batch, self.pending[:] = list(self.pending), []
        if not batch:
            return []
        results = self.fw.analyze_batch(batch)
        rows = []
        for rec, res in zip(batch, results):
            action = self.policy.decide(rec, res)
            label = label_flow(rec, res)
            self.counts[res["decision"]] += 1
            rows.append({
                "timestamp": round(rec["start"], 3), "src_ip": rec["src_ip"], "dst_ip": rec["dst_ip"],
                "protocol": rec["protocol_type"], "src_port": rec["src_port"], "dst_port": rec["dst_port"],
                "service": rec["service"], "flag": rec["flag"], "duration": round(rec["duration"], 3),
                "packets": rec["packets"], "src_bytes": rec["src_bytes"], "dst_bytes": rec["dst_bytes"],
                "decision": res["decision"], "confidence": round(res["dnn_confidence"], 4),
                "anomaly_ratio": round(res["anomaly_ratio"], 4), "action": action,
                "blocked": action == "block", "reason": res["reason"], "event_label": label})
            if action == "block" and self.alerts and self.policy.enforce:
                try:
                    self.alerts.send_alert(f"AI Firewall: blocked {rec['src_ip']}", f"{label}\n{res['reason']}")
                except Exception:
                    pass
        with open(self.log_file, "a", newline="") as f:
            csv.DictWriter(f, fieldnames=LOG_FIELDS).writerows(rows)
        if self.verbose:
            for r in rows:
                if r["decision"] != "ALLOW":
                    print(f"[{r['decision']:10s}] {r['src_ip']}:{r['src_port']} -> {r['dst_ip']}:{r['dst_port']} "
                          f"{r['protocol']}/{r['service']} {r['flag']} ratio={r['anomaly_ratio']} p={r['confidence']} "
                          f"action={r['action']}  {r['event_label']}")
        return rows

    def run_pcap(self, path):
        n = 0
        for p in read_pcap(path):
            self.feed(p)
            n += 1
            if n % 2000 == 0:
                self.tick(now=p.ts)
        self.tick(final=True)
        return n

    def run_live(self, iface=None, bpf=BPF_NO_LOOPBACK):
        from scapy.all import AsyncSniffer

        from scapy.all import conf
        use_filter = True
        try:   # kernel BPF filters need libpcap; if it is missing, filter in Python instead
            conf.L2listen(iface=iface, filter=bpf).close()
        except Exception as e:
            use_filter = False
            print(f"Note: BPF filter unavailable ({str(e)[:60]}...); filtering in Python instead (slower).")
        skip_loopback = bpf == BPF_NO_LOOPBACK

        def on_pkt(sp):
            p = scapy_to_pkt(sp)
            if p is None or (not use_filter and skip_loopback and (p.src.startswith("127.") or p.dst.startswith("127."))):
                return
            self.feed(p)
        import signal
        signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))  # clean stop + final flush
        sniffer = AsyncSniffer(iface=iface, filter=bpf if use_filter else None, prn=on_pkt, store=False)
        sniffer.start()
        print(f"Sniffing on {iface or 'all interfaces'} (filter: {bpf}). Ctrl+C to stop.")
        try:
            while True:
                time.sleep(1.0)
                self.tick()
        except KeyboardInterrupt:
            pass
        finally:
            sniffer.stop()
            self.tick(final=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iface", help="interface to sniff (default: all)")
    ap.add_argument("--pcap", help="replay a pcap file instead of sniffing")
    ap.add_argument("--dry-run", action="store_true", help="score and log only; never touch nftables")
    ap.add_argument("--include-loopback", action="store_true", help="also capture 127.0.0.0/8 (testing; loopback is never blocked)")
    ap.add_argument("--log", default=LOG_FILE)
    ap.add_argument("--block-seconds", type=int, default=3600)
    args = ap.parse_args()

    from deploy_firewall import DeployedAIFirewall
    import nft_utils
    fw = DeployedAIFirewall()
    enforce = not args.dry_run and not args.pcap
    if enforce:
        if not nft_utils.is_root():
            print("Not running as root: decisions are recorded in the .txt files but nftables is NOT changed.")
        else:
            nft_utils.ensure_nft_setup()
    policy = ResponsePolicy(block_seconds=args.block_seconds, enforce=enforce)
    alerts = None
    try:
        from alerting import AlertManager
        alerts = AlertManager()
    except Exception:
        pass
    sensor = Sensor(fw, policy, args.log, alerts)
    if args.pcap:
        n = sensor.run_pcap(args.pcap)
        print(f"Replayed {n} packets -> {sum(sensor.counts.values())} flows: {sensor.counts}")
    else:
        sensor.run_live(args.iface, BPF_DEFAULT if args.include_loopback else BPF_NO_LOOPBACK)
        print("Stopped.", sensor.counts)


if __name__ == "__main__":
    main()
