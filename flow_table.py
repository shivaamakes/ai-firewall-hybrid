"""Flow table: turns individual packets into KDD-style *connection records*.

This is the piece that was missing in v1. The models are trained on connection-level features, so the
sensor must aggregate packets into connections and compute the same time-window / host-window statistics.
Pure Python (no scapy import) so it can be unit-tested and fed from live capture, pcap replay or tests.

Computed here: duration, protocol, service, flag (SF/S0/REJ/...), src_bytes, dst_bytes, land,
wrong_fragment, urgent, the 9 "2-second window" features and the 10 "last-255-connections host" features.
NOT computed (network metadata cannot see them, and models do not use them): the 13 KDD content features.
"""
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Deque, Dict, List, Optional

import fw_features as ff

TCP_IDLE_HALFOPEN = 3.0     # SYN with no answer -> S0 after 3 s
TCP_IDLE_ESTABLISHED = 30.0
UDP_ICMP_IDLE = 2.0
MAX_FLOW_AGE = 60.0
CLOSED_GRACE = 5.0
SERROR = {"S0", "S1", "S2", "S3"}
RERROR = {"REJ", "RSTO", "RSTR", "RSTOS0"}


@dataclass
class Pkt:
    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    proto: str                 # tcp / udp / icmp
    flags: str = ""            # subset of "SAFRPU" for TCP
    payload: int = 0           # L4 payload bytes
    frag: int = 0              # nonzero IP fragment offset
    icmp_id: int = 0           # echo id/seq make each ping its own connection
    icmp_seq: int = 0


@dataclass
class Flow:
    key: tuple
    start: float
    last: float
    orig: str
    resp: str
    orig_port: int
    resp_port: int
    proto: str
    service: str
    group: str
    src_bytes: int = 0
    dst_bytes: int = 0
    wrong_fragment: int = 0
    urgent: int = 0
    packets: int = 0
    seen_syn: bool = False
    synack: bool = False
    established: bool = False
    orig_fin: bool = False
    resp_fin: bool = False
    orig_rst: bool = False
    resp_rst: bool = False
    resp_pkts: int = 0
    emitted: bool = False

    def flag(self) -> str:
        if self.proto != "tcp":
            return "SF"
        if not self.seen_syn:
            return "OTH"
        if self.orig_rst:
            return "RSTOS0" if self.resp_pkts == 0 else "RSTO"
        if self.resp_rst:
            return "RSTR" if (self.synack or self.established) else "REJ"
        if self.orig_fin and self.resp_fin:
            return "SF"
        if self.orig_fin:
            return "SH" if self.resp_pkts == 0 else "S2"
        if self.resp_fin:
            return "S3"
        if self.established:
            return "S1"
        return "S0"


def _norm_key(p: Pkt):
    a, b = (p.src, p.sport), (p.dst, p.dport)
    lo, hi = (a, b) if a <= b else (b, a)
    if p.proto == "icmp":
        return ("icmp", lo[0], hi[0], p.icmp_id, p.icmp_seq)
    return (p.proto, lo, hi)


class FlowTable:
    def __init__(self, on_flow: Callable[[dict], None]):
        self.on_flow = on_flow
        self.active: Dict[tuple, Flow] = {}
        self.by_dst: Dict[str, Deque[Flow]] = {}
        self.by_srv: Dict[str, Deque[Flow]] = {}
        self.now = 0.0
        self.closed: Dict[tuple, float] = {}   # recently closed TCP flows: trailing ACKs must not start a new "flow"

    # ------------------------------------------------------------------ ingest
    def add_packet(self, p: Pkt):
        self.now = max(self.now, p.ts)
        key = _norm_key(p)
        fl = self.active.get(key)
        if fl is None and p.proto == "tcp" and p.ts - self.closed.get(key, -1e9) < CLOSED_GRACE \
                and not ("S" in p.flags and "A" not in p.flags):
            return  # tail of a connection we already reported (final ACK / late RST)
        if fl is not None and p.ts - fl.start > MAX_FLOW_AGE:
            self._finish(fl)
            fl = None
        if fl is None:
            fine, group = ff.port_to_service(p.proto, p.dport)
            fl = Flow(key=key, start=p.ts, last=p.ts, orig=p.src, resp=p.dst, orig_port=p.sport,
                      resp_port=p.dport, proto=p.proto, service=fine, group=group)
            self.active[key] = fl
            self.by_dst.setdefault(fl.resp, deque(maxlen=255)).append(fl)
            self.by_srv.setdefault(fl.service, deque(maxlen=2000)).append(fl)
        fl.last = p.ts
        fl.packets += 1
        from_orig = p.src == fl.orig and p.sport == fl.orig_port
        if from_orig:
            fl.src_bytes += p.payload
        else:
            fl.dst_bytes += p.payload
            fl.resp_pkts += 1
        if p.frag:
            fl.wrong_fragment += 1
        if "U" in p.flags:
            fl.urgent += 1
        if p.proto == "tcp":
            f = p.flags
            if from_orig:
                if "S" in f and "A" not in f:
                    fl.seen_syn = True
                if "F" in f:
                    fl.orig_fin = True
                if "R" in f:
                    fl.orig_rst = True
                if fl.synack and "A" in f and "S" not in f:
                    fl.established = True
            else:
                if "S" in f and "A" in f:
                    fl.synack = True
                if "F" in f:
                    fl.resp_fin = True
                if "R" in f:
                    fl.resp_rst = True
                if fl.synack and p.payload:
                    fl.established = True
            if fl.orig_rst or fl.resp_rst or (fl.orig_fin and fl.resp_fin):
                self._finish(fl)
        self.expire(p.ts)

    # ------------------------------------------------------------------ expiry
    def expire(self, now: Optional[float] = None):
        now = self.now if now is None else now
        for fl in list(self.active.values()):
            if fl.proto == "tcp":
                idle = TCP_IDLE_ESTABLISHED if (fl.established or fl.synack) else TCP_IDLE_HALFOPEN
            else:
                idle = UDP_ICMP_IDLE
            if now - fl.last > idle:
                self._finish(fl)

    def flush(self):
        for fl in list(self.active.values()):
            self._finish(fl)

    # ------------------------------------------------------------------ record building
    def _finish(self, fl: Flow):
        if fl.emitted:
            return
        fl.emitted = True
        self.active.pop(fl.key, None)
        if fl.proto == "tcp":
            self.closed[fl.key] = fl.last
            if len(self.closed) > 20000:
                cutoff = self.now - CLOSED_GRACE
                self.closed = {k: t for k, t in self.closed.items() if t >= cutoff}
        self.on_flow(self._record(fl))

    def _record(self, fl: Flow) -> dict:
        flag = fl.flag()
        # ---- 2-second window, same destination host
        same_host = []
        for g in reversed(self.by_dst.get(fl.resp, ())):
            if g.start > fl.start:
                continue
            if fl.start - g.start > 2.0:
                break
            same_host.append(g)
        # ---- 2-second window, same service (any host)
        same_srv = []
        for g in reversed(self.by_srv.get(fl.service, ())):
            if g.start > fl.start:
                continue
            if fl.start - g.start > 2.0:
                break
            same_srv.append(g)

        def frac(items, pred):
            return sum(1 for g in items if pred(g)) / len(items) if items else 0.0

        n_h, n_s = len(same_host), len(same_srv)
        rec = {
            "duration": fl.last - fl.start,
            "src_bytes": fl.src_bytes, "dst_bytes": fl.dst_bytes,
            "land": int(fl.orig == fl.resp and fl.orig_port == fl.resp_port),
            "wrong_fragment": fl.wrong_fragment, "urgent": fl.urgent,
            "count": n_h, "srv_count": n_s,
            "serror_rate": frac(same_host, lambda g: g.flag() in SERROR),
            "srv_serror_rate": frac(same_srv, lambda g: g.flag() in SERROR),
            "rerror_rate": frac(same_host, lambda g: g.flag() in RERROR),
            "srv_rerror_rate": frac(same_srv, lambda g: g.flag() in RERROR),
            "same_srv_rate": frac(same_host, lambda g: g.group == fl.group),
            "srv_diff_host_rate": frac(same_srv, lambda g: g.resp != fl.resp),
        }
        rec["diff_srv_rate"] = (1.0 - rec["same_srv_rate"]) if n_h else 0.0
        # ---- host window: last 255 connections to this destination host
        hist = [g for g in self.by_dst.get(fl.resp, ()) if g.start <= fl.start]
        n = len(hist)
        srv = [g for g in hist if g.group == fl.group]
        rec.update({
            "dst_host_count": n, "dst_host_srv_count": len(srv),
            "dst_host_same_srv_rate": len(srv) / n if n else 0.0,
            "dst_host_diff_srv_rate": (1 - len(srv) / n) if n else 0.0,
            "dst_host_same_src_port_rate": frac(hist, lambda g: g.orig_port == fl.orig_port),
            "dst_host_srv_diff_host_rate": frac(srv, lambda g: g.orig != fl.orig),
            "dst_host_serror_rate": frac(hist, lambda g: g.flag() in SERROR),
            "dst_host_srv_serror_rate": frac(srv, lambda g: g.flag() in SERROR),
            "dst_host_rerror_rate": frac(hist, lambda g: g.flag() in RERROR),
            "dst_host_srv_rerror_rate": frac(srv, lambda g: g.flag() in RERROR),
        })
        rec.update({
            "protocol_type": fl.proto, "service": fl.service, "service_group": fl.group, "flag": flag,
            "src_ip": fl.orig, "dst_ip": fl.resp, "src_port": fl.orig_port, "dst_port": fl.resp_port,
            "start": fl.start, "packets": fl.packets,
        })
        return rec
