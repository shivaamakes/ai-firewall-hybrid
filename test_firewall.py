"""Environment self-check:  python test_firewall.py   (then: python -m unittest discover -s tests -v)"""
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MODELS = os.path.join(HERE, "ai_firewall_models")
REQUIRED = ["dnn_firewall.keras", "autoencoder.keras", "preprocessing.json", "anomaly_threshold.json"]


def main():
    ok = True
    print("1. model files")
    for f in REQUIRED:
        exists = os.path.exists(os.path.join(MODELS, f))
        ok &= exists
        print(f"   {'OK  ' if exists else 'MISSING'} {f}")
    if not ok:
        print("   -> run: python train_models.py --train KDDTrain+.txt --test KDDTest+.txt")
        return 1
    print("2. models load and score")
    from deploy_firewall import DeployedAIFirewall
    fw = DeployedAIFirewall()
    r = fw.analyze_flow({"protocol_type": "tcp", "service_group": "web", "flag": "S0", "count": 200, "srv_count": 200,
                         "serror_rate": 1.0, "srv_serror_rate": 1.0, "same_srv_rate": 1.0, "dst_host_count": 255,
                         "dst_host_srv_count": 255, "dst_host_same_srv_rate": 1.0, "dst_host_serror_rate": 1.0,
                         "dst_host_srv_serror_rate": 1.0})
    print(f"   SYN-flood-like flow -> {r['decision']} (P={r['dnn_confidence']:.2f}, ratio={r['anomaly_ratio']:.1f})")
    print("3. nftables:", "nft found" if shutil.which("nft") else "nft NOT found (enforcement unavailable; dry-run still works)")
    print("4. root:", "yes" if hasattr(os, "geteuid") and os.geteuid() == 0 else "no (capture and nftables need root)")
    try:
        import scapy.all  # noqa: F401
        print("5. scapy: OK")
    except Exception as e:
        print("5. scapy: missing", e)
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
