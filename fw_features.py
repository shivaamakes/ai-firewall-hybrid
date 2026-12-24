"""Shared feature schema used by BOTH training (train_models.py) and the live sensor.

Why this file exists: the original project trained on 41 KDD connection features but fed the
models packet-level values, so live traffic looked abnormal (train/serve skew). Now the models are
trained ONLY on the 25 numeric + 3 categorical features that a flow-based sensor can really compute
from packet metadata (no payload inspection). The 13 KDD "content" features (logins, shells, ...)
are dropped because a network sensor cannot see them.
"""
import json
import numpy as np

NUMERIC = [
    # basic connection features
    "duration", "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent",
    # 2-second time-window features (same destination host / same service)
    "count", "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    # last-255-connections host-window features
    "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]
LOG_FEATURES = ["duration", "src_bytes", "dst_bytes", "count", "srv_count",
                "dst_host_count", "dst_host_srv_count"]  # heavy-tailed -> log1p before scaling

PROTOCOLS = ["tcp", "udp", "icmp"]
SERVICES = ["web", "dns", "mail", "ftp", "ssh", "telnet", "ntp", "icmp", "private", "other"]
FLAGS = ["SF", "S0", "S1", "S2", "S3", "REJ", "RSTO", "RSTR", "RSTOS0", "SH", "OTH"]

CATEGORICAL = {"protocol_type": PROTOCOLS, "service_group": SERVICES, "flag": FLAGS}
INPUT_DIM = len(NUMERIC) + sum(len(v) for v in CATEGORICAL.values())

# KDD service name -> coarse group (training side)
_KDD_GROUPS = {
    "web": ["http", "http_443", "http_8001", "http_2784"],
    "dns": ["domain", "domain_u"],
    "mail": ["smtp", "pop_3", "pop_2", "imap4"],
    "ftp": ["ftp", "ftp_data", "tftp_u"],
    "ssh": ["ssh"], "telnet": ["telnet"], "ntp": ["ntp_u"],
    "icmp": ["ecr_i", "eco_i", "urp_i", "tim_i", "urh_i", "red_i"],
    "private": ["private"],
}
KDD_SERVICE_TO_GROUP = {s: g for g, lst in _KDD_GROUPS.items() for s in lst}

# destination port -> (fine service name, group) (sensor side)
PORT_SERVICE = {
    80: "http", 8080: "http", 8000: "http", 443: "https", 8443: "https",
    53: "domain", 5353: "domain", 25: "smtp", 465: "smtp", 587: "smtp", 110: "pop_3", 995: "pop_3",
    143: "imap4", 993: "imap4", 21: "ftp", 20: "ftp_data", 22: "ssh", 23: "telnet", 123: "ntp_u",
}
_FINE_TO_GROUP = {"http": "web", "https": "web", "domain": "dns", "smtp": "mail", "pop_3": "mail",
                  "imap4": "mail", "ftp": "ftp", "ftp_data": "ftp", "ssh": "ssh", "telnet": "telnet",
                  "ntp_u": "ntp", "icmp": "icmp"}


def port_to_service(proto: str, dport: int):
    """Returns (fine_service_key, group). Unknown ports are 'other' (never 'private')."""
    if proto == "icmp":
        return "icmp", "icmp"
    fine = PORT_SERVICE.get(int(dport), f"port_{int(dport)}")
    return fine, _FINE_TO_GROUP.get(fine, "other")


class Preprocessor:
    """JSON-serialisable replacement for sklearn pickles (no version-mismatch problems)."""

    def __init__(self, mean=None, scale=None):
        self.mean = None if mean is None else np.asarray(mean, dtype=np.float32)
        self.scale = None if scale is None else np.asarray(scale, dtype=np.float32)

    def fit(self, num_matrix: np.ndarray):
        x = self._num_transform(num_matrix)
        self.mean = x.mean(axis=0).astype(np.float32)
        s = x.std(axis=0)
        s[s < 1e-6] = 1.0
        self.scale = s.astype(np.float32)
        return self

    @staticmethod
    def _num_transform(m):
        m = np.array(m, dtype=np.float64, copy=True)
        for f in LOG_FEATURES:
            i = NUMERIC.index(f)
            m[:, i] = np.log1p(np.clip(m[:, i], 0, None))
        return m

    def transform_arrays(self, num_matrix, protocol, service_group, flag):
        x = (self._num_transform(num_matrix) - self.mean) / self.scale
        x = np.clip(x, -10, 10)  # keep rare extremes from dominating
        cats = []
        for col, vocab in ((protocol, PROTOCOLS), (service_group, SERVICES), (flag, FLAGS)):
            oh = np.zeros((len(col), len(vocab)), dtype=np.float32)
            idx = {v: i for i, v in enumerate(vocab)}
            for r, val in enumerate(col):
                oh[r, idx.get(val, idx.get("other", idx.get("OTH", 0)))] = 1.0  # unknown -> neutral bucket
            cats.append(oh)
        return np.hstack([x.astype(np.float32)] + cats)

    def transform_records(self, records):
        """records: list of dicts holding NUMERIC keys + protocol_type, service_group, flag."""
        num = np.array([[float(r.get(k, 0.0)) for k in NUMERIC] for r in records])
        return self.transform_arrays(num, [r.get("protocol_type", "tcp") for r in records],
                                     [r.get("service_group", "other") for r in records],
                                     [r.get("flag", "OTH") for r in records])

    def save(self, path):
        with open(path, "w") as f:
            json.dump({"numeric": NUMERIC, "log_features": LOG_FEATURES, "mean": self.mean.tolist(),
                       "scale": self.scale.tolist(), "categorical": CATEGORICAL}, f, indent=1)

    @classmethod
    def load(cls, path):
        with open(path) as f:
            d = json.load(f)
        if d["numeric"] != NUMERIC:
            raise ValueError("preprocessing.json does not match fw_features.NUMERIC; retrain the models")
        return cls(d["mean"], d["scale"])
