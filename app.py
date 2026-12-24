"""Offline analyser (Streamlit): upload a PCAP or a CSV of flow records and see the AI decision per flow.

    streamlit run app.py

Accepted inputs
  * .pcap / .pcapng            -> packets are grouped into flows exactly like the live sensor does
  * CSV with a header          -> needs the columns of fw_features.NUMERIC + protocol_type, service_group, flag
  * NSL-KDD file (no header)   -> KDDTrain+.txt / KDDTest+.txt style, 41-43 columns
"""
import os
import tempfile

import pandas as pd
import plotly.express as px
import streamlit as st

import fw_features as ff
from deploy_firewall import DeployedAIFirewall
from flow_table import FlowTable

st.set_page_config(page_title="AI Firewall - offline analyser", layout="wide")
st.title("AI Firewall - offline analyser")


@st.cache_resource
def load_firewall():
    return DeployedAIFirewall()


def flows_from_pcap(data: bytes):
    from capture import read_pcap
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
        f.write(data)
        path = f.name
    recs = []
    ft = FlowTable(recs.append)
    try:
        for p in read_pcap(path):
            ft.add_packet(p)
    finally:
        os.unlink(path)
    ft.flush()
    return pd.DataFrame(recs)


def flows_from_csv(file):
    df = pd.read_csv(file, header="infer")
    if set(ff.NUMERIC).issubset(df.columns):
        if "service_group" not in df.columns and "service" in df.columns:
            df["service_group"] = df["service"].map(ff.KDD_SERVICE_TO_GROUP).fillna("other")
        return df
    file.seek(0)
    raw = pd.read_csv(file, header=None)
    if raw.shape[1] >= 41:
        import train_models as T
        raw = raw.iloc[:, :len(T.KDD_COLS)]
        raw.columns = T.KDD_COLS[:raw.shape[1]]
        raw["service_group"] = raw["service"].map(ff.KDD_SERVICE_TO_GROUP).fillna("other")
        return raw
    raise ValueError("Unrecognised CSV layout")


up = st.file_uploader("Upload .pcap / .pcapng or CSV", type=["pcap", "pcapng", "csv", "txt"])
if up is None:
    st.info("Upload a capture or a flow CSV to analyse. Nothing is blocked from this page; it only scores.")
    st.stop()

try:
    df = flows_from_pcap(up.getvalue()) if up.name.lower().endswith(("pcap", "pcapng")) else flows_from_csv(up)
except Exception as e:
    st.error(f"Could not read the file: {e}")
    st.stop()
if df.empty:
    st.warning("No IPv4 TCP/UDP/ICMP flows found.")
    st.stop()

fw = load_firewall()
res = pd.DataFrame(fw.analyze_batch(df.to_dict("records")))
out = pd.concat([df.reset_index(drop=True), res], axis=1)
c = out["decision"].value_counts()
a, b, d, e = st.columns(4)
a.metric("Flows", len(out)); b.metric("BLOCK", int(c.get("BLOCK", 0)))
d.metric("QUARANTINE", int(c.get("QUARANTINE", 0))); e.metric("ALLOW", int(c.get("ALLOW", 0)))
st.plotly_chart(px.histogram(out, x="decision", color="decision", title="Decisions"), width="stretch")
if "src_ip" in out.columns:
    top = out[out.decision != "ALLOW"].groupby("src_ip").size().sort_values(ascending=False).head(10)
    if not top.empty:
        st.markdown("### Top flagged sources")
        st.dataframe(top.rename("flagged flows"))
st.markdown("### Flow details")
show = [c for c in ["src_ip", "dst_ip", "protocol_type", "service", "flag", "duration", "src_bytes", "dst_bytes",
                    "decision", "dnn_confidence", "anomaly_ratio", "reason"] if c in out.columns]
st.dataframe(out[show], width="stretch")
st.download_button("Download results (CSV)", out.to_csv(index=False), "analysis.csv")
