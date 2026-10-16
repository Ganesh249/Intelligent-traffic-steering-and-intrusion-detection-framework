"""Stage 2 (part 1) - feature extraction and rule-based traffic-type classification."""
from __future__ import annotations

import numpy as np
import pandas as pd

MIN_DURATION = 0.05  # seconds; avoids absurd rates for very short flows

# Columns fed to the ML model, in this exact order.
MODEL_FEATURES = [
    "is_tcp", "is_udp", "is_web", "is_dns", "is_admin", "is_high_port",
    "duration", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes",
    "total_pkts", "total_bytes", "pps", "bps", "avg_pkt_size", "resp_ratio",
    "syn_ratio", "dns_qname_len", "failed_ratio", "src_flow_count", "distinct_ports",
]


def classify_traffic_type(df: pd.DataFrame, cfg: dict) -> pd.Series:
    """Rule-based traffic-type classification from protocol and destination port.

    ``web``   - TCP to a web port (80/443/8080/8443)
    ``dns``   - UDP/TCP to port 53
    ``other`` - everything else (SSH, mail, databases, NTP, ...)
    """
    t = cfg["traffic"]
    is_web = (df["protocol"] == "TCP") & df["dst_port"].isin(t["web_ports"])
    is_dns = df["dst_port"].isin(t["dns_ports"])
    return pd.Series(np.where(is_dns, "dns", np.where(is_web, "web", "other")), index=df.index)


def add_derived(df: pd.DataFrame, cfg: dict) -> pd.DataFrame:
    """Return a copy of ``df`` with derived flow features and the traffic type."""
    t = cfg["traffic"]
    out = df.copy()
    out["total_pkts"] = out["fwd_pkts"] + out["bwd_pkts"]
    out["total_bytes"] = out["fwd_bytes"] + out["bwd_bytes"]
    dur = out["duration"].clip(lower=MIN_DURATION)
    out["pps"] = out["total_pkts"] / dur
    out["bps"] = out["total_bytes"] / dur
    out["avg_pkt_size"] = out["total_bytes"] / out["total_pkts"].clip(lower=1)
    out["resp_ratio"] = out["bwd_bytes"] / (out["fwd_bytes"] + 1.0)
    out["is_tcp"] = (out["protocol"] == "TCP").astype(int)
    out["is_udp"] = (out["protocol"] == "UDP").astype(int)
    out["is_web"] = ((out["protocol"] == "TCP") & out["dst_port"].isin(t["web_ports"])).astype(int)
    out["is_dns"] = out["dst_port"].isin(t["dns_ports"]).astype(int)
    out["is_admin"] = out["dst_port"].isin(t["remote_admin_ports"]).astype(int)
    out["is_high_port"] = ((out["dst_port"] >= 1024) & (out["is_web"] == 0)).astype(int)
    out["traffic_type"] = classify_traffic_type(out, cfg)
    return out
