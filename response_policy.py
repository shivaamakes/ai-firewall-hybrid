"""Turns per-flow AI decisions into enforcement actions, plus human-readable labels.

Why: a single flow's score can be wrong. Enforcement therefore needs repeated evidence from the same
source, and never touches protected addresses (own IPs, loopback, whitelist). Blocks expire.

    flow decision   evidence from same source (sliding window)            action
    BLOCK           >= block_hits BLOCK flows  OR  >= flag_hits flagged     block (expiring nftables entry)
    QUARANTINE/BLOCK >= rate_limit_hits flagged flows                       rate_limit (nftables limit rule)
    anything else                                                           none (logged only)
"""
from collections import defaultdict, deque

import nft_utils


class ResponsePolicy:
    def __init__(self, window=10.0, block_hits=3, flag_hits=25, rate_limit_hits=5,
                 block_seconds=nft_utils.DEFAULT_BLOCK_SECONDS,
                 quarantine_seconds=nft_utils.DEFAULT_QUARANTINE_SECONDS,
                 enforce_inbound_only=True, enforce=True):
        self.window, self.block_hits, self.flag_hits, self.rate_limit_hits = window, block_hits, flag_hits, rate_limit_hits
        self.block_seconds, self.quarantine_seconds = block_seconds, quarantine_seconds
        self.enforce_inbound_only, self.enforce = enforce_inbound_only, enforce
        self.hist = defaultdict(deque)          # src_ip -> deque[(time, decision)]
        self.blocked_now, self.limited_now = {}, {}   # ip -> expiry time (avoid repeated nft calls)

    def decide(self, rec: dict, res: dict) -> str:
        """Returns the action: 'block', 'rate_limit' or 'none'. Performs enforcement if enabled."""
        src, now, decision = rec["src_ip"], rec["start"], res["decision"]
        h = self.hist[src]
        while h and now - h[0][0] > self.window:
            h.popleft()
        if decision != "ALLOW":
            h.append((now, decision))
        n_block = sum(1 for _, d in h if d == "BLOCK")
        n_flag = len(h)

        if self.enforce_inbound_only and rec["dst_ip"] not in nft_utils.local_ips():
            return "none"                       # outbound traffic from this host: observe only
        if nft_utils.is_protected(src):
            return "none"

        action = "none"
        if n_block >= self.block_hits or n_flag >= self.flag_hits:
            action = "block"
        elif n_flag >= self.rate_limit_hits:
            action = "rate_limit"
        if not self.enforce:
            return action
        if action == "block" and self.blocked_now.get(src, 0) < now:
            nft_utils.block_ip(src, self.block_seconds)
            self.blocked_now[src] = now + self.block_seconds
        elif action == "rate_limit" and self.limited_now.get(src, 0) < now and src not in self.blocked_now:
            nft_utils.quarantine_ip(src, self.quarantine_seconds)
            self.limited_now[src] = now + self.quarantine_seconds
        return action


def label_flow(rec: dict, res: dict) -> str:
    """Plain-language label derived from the flow's own evidence (not a guess from packet counts)."""
    if res["decision"] == "ALLOW":
        return "Normal"
    flag, proto = rec["flag"], rec["protocol_type"]
    if proto == "tcp" and flag in ("S0", "S1", "S2", "S3") and rec["serror_rate"] > 0.8 and rec["count"] >= 20:
        return "SYN flood pattern (many half-open connections)"
    if proto == "tcp" and rec["dst_host_diff_srv_rate"] > 0.5 and rec["dst_host_count"] >= 20 and (
            rec["rerror_rate"] > 0.5 or rec["serror_rate"] > 0.5 or rec["dst_host_rerror_rate"] > 0.5):
        return "Port scan pattern (many services probed, mostly refused)"
    if proto == "icmp" and rec["count"] >= 20:
        return "ICMP flood pattern"
    if proto == "udp" and rec["count"] >= 20:
        return "UDP flood pattern"
    if rec["src_bytes"] > 100000 or rec["dst_bytes"] > 5000000:
        return "Unusually large transfer"
    return "Unusual connection (AI anomaly score)"
