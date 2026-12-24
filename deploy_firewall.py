"""Runtime AI engine: supervised DNN + autoencoder on flow (connection) records.

Decision rule (thresholds are read from ai_firewall_models/anomaly_threshold.json - nothing hard-coded):
    P(attack) >= dnn_block_threshold                      -> BLOCK       (confident known attack)
    P(attack) >= dnn_quarantine_threshold or
    autoencoder error / threshold > anomaly_ratio_threshold -> QUARANTINE (suspicious / possible zero-day)
    otherwise                                             -> ALLOW
"""
import json
import os
import warnings

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
warnings.filterwarnings("ignore")

import numpy as np
import tensorflow as tf

import fw_features as ff

HERE = os.path.dirname(os.path.abspath(__file__))


class DeployedAIFirewall:
    def __init__(self, model_path: str = None):
        model_path = model_path or os.path.join(HERE, "ai_firewall_models")
        self.dnn = tf.keras.models.load_model(os.path.join(model_path, "dnn_firewall.keras"), compile=False)
        self.autoencoder = tf.keras.models.load_model(os.path.join(model_path, "autoencoder.keras"), compile=False)
        self.pre = ff.Preprocessor.load(os.path.join(model_path, "preprocessing.json"))
        with open(os.path.join(model_path, "anomaly_threshold.json")) as f:
            t = json.load(f)
        self.anomaly_threshold = float(t["threshold"])
        self.block_p = float(t.get("dnn_block_threshold", 0.9))
        self.quarantine_p = float(t.get("dnn_quarantine_threshold", 0.5))
        self.quarantine_ratio = float(t.get("anomaly_ratio_threshold", 1.0))

    # ------------------------------------------------------------------ scoring
    def analyze_batch(self, records):
        """records: list of flow dicts (see flow_table.py). Returns one result dict per record."""
        if not records:
            return []
        x = self.pre.transform_records(records)
        p = self.dnn(x, training=False).numpy().ravel()
        recon = self.autoencoder(x, training=False).numpy()
        ratio = np.mean((x - recon) ** 2, axis=1) / self.anomaly_threshold
        out = []
        for conf, r in zip(p, ratio):
            conf, r = float(conf), float(r)
            if conf >= self.block_p:
                decision, reason = "BLOCK", f"DNN attack probability {conf:.2f} >= {self.block_p}"
            elif conf >= self.quarantine_p or r > self.quarantine_ratio:
                decision = "QUARANTINE"
                reason = (f"DNN probability {conf:.2f} >= {self.quarantine_p}" if conf >= self.quarantine_p
                          else f"anomaly ratio {r:.2f} > {self.quarantine_ratio}")
            else:
                decision, reason = "ALLOW", "looks like normal traffic"
            out.append({"decision": decision, "dnn_confidence": conf, "anomaly_ratio": r, "reason": reason})
        return out

    def autoencoder_errors(self, records):
        x = self.pre.transform_records(records)
        recon = self.autoencoder(x, training=False).numpy()
        return np.mean((x - recon) ** 2, axis=1)

    def recalibrate(self, records, percentile=99.0, path=None):
        """Set the anomaly threshold from YOUR benign traffic (percentile of autoencoder error) and save it."""
        path = path or os.path.join(HERE, "ai_firewall_models", "anomaly_threshold.json")
        err = self.autoencoder_errors(records)
        new = float(np.percentile(err, percentile))
        with open(path) as f:
            t = json.load(f)
        t.update({"threshold": new, "calibrated_on": f"{len(records)} local benign flows, {percentile}th percentile",
                  "previous_threshold": t.get("threshold")})
        with open(path, "w") as f:
            json.dump(t, f, indent=1)
        self.anomaly_threshold = new
        return new

    def analyze_flow(self, record: dict) -> dict:
        return self.analyze_batch([record])[0]

    # kept so older scripts (api.py, testapp.py) still work
    analyze_packet = analyze_flow


if __name__ == "__main__":
    fw = DeployedAIFirewall()
    normal_web = dict(protocol_type="tcp", service_group="web", flag="SF", duration=0.4, src_bytes=300,
                      dst_bytes=5000, count=1, srv_count=3, dst_host_count=4, dst_host_srv_count=4,
                      dst_host_same_srv_rate=1.0, dst_host_same_src_port_rate=0.25)
    syn_flood = dict(protocol_type="tcp", service_group="web", flag="S0", count=180, srv_count=180,
                     serror_rate=1.0, srv_serror_rate=1.0, same_srv_rate=1.0, dst_host_count=255,
                     dst_host_srv_count=255, dst_host_same_srv_rate=1.0, dst_host_serror_rate=1.0,
                     dst_host_srv_serror_rate=1.0, dst_host_same_src_port_rate=0.01)
    for name, rec in (("normal web request", normal_web), ("SYN flood connection", syn_flood)):
        r = fw.analyze_flow(rec)
        print(f"{name:22s} -> {r['decision']:10s} P(attack)={r['dnn_confidence']:.3f} "
              f"anomaly_ratio={r['anomaly_ratio']:.2f}  ({r['reason']})")
