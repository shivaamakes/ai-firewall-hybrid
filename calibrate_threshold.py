"""Calibrate the autoencoder threshold on YOUR network's normal traffic (do this on a quiet, clean network).

    python calibrate_threshold.py --pcap clean_capture.pcap           # offline, no root
    sudo -E $(which python) calibrate_threshold.py --live 300         # capture 5 minutes of normal use

The shipped threshold comes from NSL-KDD (a 1998 lab network). A threshold learned from your own benign flows
is what keeps false alarms low on your real traffic. Re-run it whenever your network changes.
"""
import argparse
import time

from capture import BPF_NO_LOOPBACK, read_pcap, scapy_to_pkt
from flow_table import FlowTable


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--pcap")
    g.add_argument("--live", type=int, metavar="SECONDS")
    ap.add_argument("--iface")
    ap.add_argument("--percentile", type=float, default=99.0)
    a = ap.parse_args()

    from deploy_firewall import DeployedAIFirewall
    fw = DeployedAIFirewall()
    recs = []
    ft = FlowTable(recs.append)
    if a.pcap:
        for p in read_pcap(a.pcap):
            ft.add_packet(p)
    else:
        from scapy.all import AsyncSniffer
        sn = AsyncSniffer(iface=a.iface, filter=BPF_NO_LOOPBACK, store=False,
                          prn=lambda sp: (lambda p: ft.add_packet(p) if p else None)(scapy_to_pkt(sp)))
        sn.start()
        time.sleep(a.live)
        sn.stop()
    ft.flush()
    if len(recs) < 50:
        raise SystemExit(f"Only {len(recs)} flows captured; need at least 50 for a meaningful threshold.")
    old = fw.anomaly_threshold
    new = fw.recalibrate(recs, a.percentile)
    print(f"{len(recs)} flows. threshold {old:.5f} -> {new:.5f} (saved to ai_firewall_models/anomaly_threshold.json)")


if __name__ == "__main__":
    main()
