"""Reproducible training script (the original project had no training code in the repo).

Usage:
    python train_models.py --train KDDTrain+.txt --test KDDTest+.txt

Data: NSL-KDD (KDDTrain+.txt / KDDTest+.txt), downloadable from the NSL-KDD page of the Canadian
Institute for Cybersecurity or any mirror. Only features a flow-based sensor can compute are used
(see fw_features.py).

Outputs into ai_firewall_models/: dnn_firewall.keras, autoencoder.keras, preprocessing.json,
anomaly_threshold.json, firewall_config.json, training_report.json
"""
import argparse
import json
import os
import numpy as np
import pandas as pd

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers
from sklearn.model_selection import train_test_split
from sklearn.metrics import (accuracy_score, precision_recall_fscore_support, confusion_matrix,
                             roc_auc_score)

import fw_features as ff

KDD_COLS = ["duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land",
            "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in", "num_compromised",
            "root_shell", "su_attempted", "num_root", "num_file_creations", "num_shells",
            "num_access_files", "num_outbound_cmds", "is_host_login", "is_guest_login", "count",
            "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
            "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
            "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
            "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
            "dst_host_srv_serror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
            "label", "difficulty"]

FAMILY = {}
for fam, names in {
    "DoS": "back land neptune pod smurf teardrop apache2 udpstorm processtable worm mailbomb",
    "Probe": "satan ipsweep nmap portsweep mscan saint",
    "R2L": "guess_passwd ftp_write imap phf multihop warezmaster warezclient spy xlock xsnoop snmpguess snmpgetattack httptunnel sendmail named",
    "U2R": "buffer_overflow loadmodule perl rootkit ps sqlattack xterm",
}.items():
    for n in names.split():
        FAMILY[n] = fam

MODELS_DIR = "ai_firewall_models"


def load(path):
    df = pd.read_csv(path, header=None, names=KDD_COLS)
    df["service_group"] = df["service"].map(ff.KDD_SERVICE_TO_GROUP).fillna("other")
    df["is_attack"] = (df["label"] != "normal").astype(int)
    df["family"] = df["label"].map(lambda l: "normal" if l == "normal" else FAMILY.get(l, "other"))
    return df


def matrices(df, pre):
    num = df[ff.NUMERIC].to_numpy(dtype=float)
    return pre.transform_arrays(num, df["protocol_type"].tolist(), df["service_group"].tolist(),
                                df["flag"].tolist())


def build_dnn(d):
    m = keras.Sequential([
        layers.Input((d,)),
        layers.GaussianNoise(0.05),
        layers.Dense(128), layers.BatchNormalization(), layers.ReLU(), layers.Dropout(0.3),
        layers.Dense(64), layers.BatchNormalization(), layers.ReLU(), layers.Dropout(0.3),
        layers.Dense(32), layers.BatchNormalization(), layers.ReLU(), layers.Dropout(0.2),
        layers.Dense(1, activation="sigmoid"),
    ])
    m.compile(optimizer=keras.optimizers.Adam(1e-3), loss="binary_crossentropy",
              metrics=["accuracy"])
    return m


def build_ae(d):
    m = keras.Sequential([
        layers.Input((d,)),
        layers.GaussianNoise(0.05),
        layers.Dense(64, activation="relu"), layers.BatchNormalization(),
        layers.Dense(32, activation="relu"),
        layers.Dense(12, activation="relu"),  # bottleneck
        layers.Dense(32, activation="relu"),
        layers.Dense(64, activation="relu"),
        layers.Dense(d, activation="linear"),
    ])
    m.compile(optimizer=keras.optimizers.Adam(1e-3), loss="mse")
    return m


def recon_error(ae, x):
    r = ae.predict(x, batch_size=2048, verbose=0)
    return np.mean((x - r) ** 2, axis=1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", required=True)
    ap.add_argument("--test", required=True)
    ap.add_argument("--epochs", type=int, default=40)
    a = ap.parse_args()
    keras.utils.set_random_seed(42)
    os.makedirs(MODELS_DIR, exist_ok=True)

    tr, te = load(a.train), load(a.test)
    tr = tr.drop_duplicates(subset=KDD_COLS[:-2]).reset_index(drop=True)
    pre = ff.Preprocessor().fit(tr[ff.NUMERIC].to_numpy(dtype=float))
    X, y = matrices(tr, pre), tr["is_attack"].to_numpy()
    Xte, yte = matrices(te, pre), te["is_attack"].to_numpy()
    print("input dim", X.shape[1], "train", X.shape, "test", Xte.shape)

    Xtr, Xva, ytr, yva = train_test_split(X, y, test_size=0.15, stratify=y, random_state=42)

    # ---------------- supervised DNN
    dnn = build_dnn(X.shape[1])
    dnn.fit(Xtr, ytr, validation_data=(Xva, yva), epochs=a.epochs, batch_size=256, verbose=2,
            callbacks=[keras.callbacks.EarlyStopping(patience=5, restore_best_weights=True,
                                                     monitor="val_loss")])
    p_va = dnn.predict(Xva, batch_size=2048, verbose=0).ravel()
    p_te = dnn.predict(Xte, batch_size=2048, verbose=0).ravel()

    # ---------------- autoencoder on NORMAL traffic only
    Xn = Xtr[ytr == 0]
    Xn_tr, Xn_va = train_test_split(Xn, test_size=0.15, random_state=42)
    ae = build_ae(X.shape[1])
    ae.fit(Xn_tr, Xn_tr, validation_data=(Xn_va, Xn_va), epochs=a.epochs, batch_size=256,
           verbose=2, callbacks=[keras.callbacks.EarlyStopping(patience=5, restore_best_weights=True)])
    err_nva = recon_error(ae, Xn_va)
    threshold = float(np.percentile(err_nva, 97))  # 3% false-alarm budget on clean validation traffic
    err_te = recon_error(ae, Xte)
    ratio_te = err_te / threshold

    # ---------------- metrics
    def prf(yt, yp):
        p, r, f, _ = precision_recall_fscore_support(yt, yp, average="binary", zero_division=0)
        return {"precision": round(float(p), 4), "recall": round(float(r), 4), "f1": round(float(f), 4)}

    rep = {"dataset": "NSL-KDD KDDTrain+ (de-duplicated) / KDDTest+ (official test split, contains unseen attacks)",
           "n_train": int(len(tr)), "n_test": int(len(te)), "input_dim": int(X.shape[1])}
    rep["dnn_test"] = {"accuracy": round(float(accuracy_score(yte, p_te > 0.5)), 4),
                       "auc": round(float(roc_auc_score(yte, p_te)), 4), **prf(yte, p_te > 0.5)}
    rep["autoencoder_test"] = {"threshold": threshold, "auc": round(float(roc_auc_score(yte, err_te)), 4),
                               **prf(yte, ratio_te > 1.0),
                               "false_positive_rate_normal": round(float((ratio_te[yte == 0] > 1).mean()), 4)}

    # fused decision (same logic as deploy_firewall.py)
    BLOCK_T, QUAR_P, QUAR_R = 0.90, 0.50, 1.0
    dec = np.where(p_te >= BLOCK_T, "BLOCK", np.where((p_te >= QUAR_P) | (ratio_te > QUAR_R), "QUARANTINE", "ALLOW"))
    flagged = dec != "ALLOW"
    rep["fused_test"] = {"block_threshold": BLOCK_T, "quarantine_prob": QUAR_P, "quarantine_ratio": QUAR_R,
                         **prf(yte, flagged.astype(int)),
                         "accuracy": round(float(accuracy_score(yte, flagged)), 4),
                         "false_positive_rate_normal": round(float(flagged[yte == 0].mean()), 4),
                         "block_precision": round(float((yte[dec == "BLOCK"] == 1).mean()), 4) if (dec == "BLOCK").any() else None,
                         "decision_counts": {k: int((dec == k).sum()) for k in ("BLOCK", "QUARANTINE", "ALLOW")},
                         "confusion_matrix [[TN,FP],[FN,TP]]": confusion_matrix(yte, flagged).tolist()}
    fam = {}
    for f in sorted(set(te["family"]) - {"normal"}):
        m = (te["family"] == f).to_numpy()
        fam[f] = {"n": int(m.sum()), "dnn_recall": round(float((p_te[m] > 0.5).mean()), 4),
                  "autoencoder_recall": round(float((ratio_te[m] > 1).mean()), 4),
                  "fused_recall": round(float(flagged[m].mean()), 4)}
    rep["per_family_recall_test"] = fam
    rep["notes"] = ("KDDTest+ deliberately contains attack types absent from training, so scores are lower than "
                    "random-split numbers. R2L/U2R attacks are mostly visible only in payload/content features that a "
                    "network sensor cannot see, so recall on them is expected to be low.")
    print(json.dumps(rep, indent=1))

    dnn.save(f"{MODELS_DIR}/dnn_firewall.keras")
    ae.save(f"{MODELS_DIR}/autoencoder.keras")
    pre.save(f"{MODELS_DIR}/preprocessing.json")
    with open(f"{MODELS_DIR}/anomaly_threshold.json", "w") as f:
        json.dump({"threshold": threshold, "dnn_block_threshold": BLOCK_T,
                   "dnn_quarantine_threshold": QUAR_P, "anomaly_ratio_threshold": QUAR_R,
                   "threshold_method": "97th percentile of autoencoder MSE on held-out NORMAL training data. "
                                       "Recalibrate on your own benign traffic with calibrate_threshold.py"}, f, indent=1)
    with open(f"{MODELS_DIR}/firewall_config.json", "w") as f:
        json.dump({"feature_set": "flow-based, 25 numeric + 3 categorical (see fw_features.py)",
                   "dnn_input_dim": int(X.shape[1]), "numeric_features": ff.NUMERIC,
                   "categorical_features": ff.CATEGORICAL, "dnn_accuracy_kddtest": rep["dnn_test"]["accuracy"],
                   "anomaly_f1_kddtest": rep["autoencoder_test"]["f1"]}, f, indent=1)
    with open(f"{MODELS_DIR}/training_report.json", "w") as f:
        json.dump(rep, f, indent=1)


if __name__ == "__main__":
    main()
