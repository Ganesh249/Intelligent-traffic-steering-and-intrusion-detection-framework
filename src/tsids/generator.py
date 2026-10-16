"""Synthetic network-flow generator (Stage 1: traffic ingestion source).

The framework consumes *flow records*: one row per flow with the features named in
``RAW_COLUMNS``.  This module produces labelled flow records for

* training / testing the ML threat model (``generate_labeled``), and
* a time-stamped traffic scenario with benign background, a web flash crowd and
  several attack campaigns (``generate_scenario``) that is replayed through the
  steering engine.

Real flow exports (CICFlowMeter, NetFlow, Zeek ...) can be mapped onto the same
columns and loaded with ``tsids.ingest.load_flows_csv``.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

RAW_COLUMNS = [
    "protocol",        # "TCP" | "UDP"
    "dst_port",        # destination port
    "duration",        # flow duration in seconds
    "fwd_pkts",        # packets client -> server
    "bwd_pkts",        # packets server -> client
    "fwd_bytes",       # bytes client -> server
    "bwd_bytes",       # bytes server -> client
    "syn_ratio",       # share of forward packets that are bare SYNs
    "dns_qname_len",   # DNS query-name length (0 for non-DNS flows)
    "failed_ratio",    # share of failed attempts (resets, 401/403/404, auth failures)
    "src_flow_count",  # flows from the same source in the recent window
    "distinct_ports",  # distinct destination ports contacted by the source in the window
]

_WEB_PORTS = {80, 443, 8080, 8443}   # only used to keep the overlap step consistent with the rule classifier

ATTACK_TYPES = ["port_scan", "syn_flood", "dns_tunnel", "web_attack", "ssh_bruteforce", "dns_flood"]
LABELS = ["benign"] + ATTACK_TYPES


# ----------------------------------------------------------------------------- helpers
def _pois(rng, lam, n, lo=0):
    return rng.poisson(lam, n) + lo


def _bytes(rng, pkts, mean, sd, lo=40, hi=1500):
    return pkts * np.clip(rng.normal(mean, sd, len(pkts)), lo, hi)


def _frame(proto, port, duration, fwd, bwd, fwd_b, bwd_b, syn, qlen, failed, srcn, ports):
    return {
        "protocol": proto,
        "dst_port": np.asarray(port, dtype=int),
        "duration": np.asarray(duration, dtype=float),
        "fwd_pkts": np.asarray(fwd, dtype=int),
        "bwd_pkts": np.asarray(bwd, dtype=int),
        "fwd_bytes": np.asarray(fwd_b, dtype=float),
        "bwd_bytes": np.asarray(bwd_b, dtype=float),
        "syn_ratio": np.clip(np.asarray(syn, dtype=float), 0, 1),
        "dns_qname_len": np.asarray(qlen, dtype=int),
        "failed_ratio": np.clip(np.asarray(failed, dtype=float), 0, 1),
        "src_flow_count": np.asarray(srcn, dtype=int),
        "distinct_ports": np.asarray(ports, dtype=int),
    }


# ----------------------------------------------------------------------------- benign
def _benign_web(rng, n):
    port = rng.choice([443, 80, 8080, 8443], size=n, p=[0.60, 0.30, 0.07, 0.03])
    duration = np.clip(rng.lognormal(-0.7, 1.0, n), 0.02, 120)
    fwd = _pois(rng, 8, n, 2)
    bwd = _pois(rng, 14, n, 2)
    fwd_b = _bytes(rng, fwd, 450, 150)
    bwd_b = _bytes(rng, bwd, 900, 400)
    # ~5 % bulk downloads: long, fast, large responses (hard negatives for rate rules)
    bulk = rng.random(n) < 0.05
    fwd = np.where(bulk, _pois(rng, 120, n, 30), fwd)
    bwd = np.where(bulk, _pois(rng, 500, n, 100), bwd)
    duration = np.where(bulk, rng.uniform(1.0, 8.0, n), duration)
    fwd_b = np.where(bulk, _bytes(rng, fwd, 500, 100), fwd_b)
    bwd_b = np.where(bulk, _bytes(rng, bwd, 1300, 100, 200), bwd_b)
    syn = 1.0 / fwd + rng.normal(0, 0.02, n)
    failed = rng.beta(1, 30, n)
    srcn = _pois(rng, 3, n, 1)
    # ~3 % busy / NAT'd clients with many parallel flows
    busy = rng.random(n) < 0.03
    srcn = np.where(busy, _pois(rng, 40, n, 10), srcn)
    failed = np.where(busy, rng.beta(2, 20, n), failed)
    # ~6 % tiny probe / health-check / aborted flows (1-3 packets): hard negatives for scan & SYN rules
    short = rng.random(n) < 0.06
    fwd = np.where(short, rng.integers(1, 4, n), fwd)
    bwd = np.where(short, rng.integers(0, 3, n), bwd)
    duration = np.where(short, rng.uniform(0.001, 0.2, n), duration)
    fwd_b = np.where(short, fwd * rng.uniform(44, 120, n), fwd_b)
    bwd_b = np.where(short, bwd * rng.uniform(40, 120, n), bwd_b)
    syn = np.where(short, rng.beta(6, 2, n), syn)
    failed = np.where(short, rng.beta(2, 6, n), failed)
    ports = _pois(rng, 0.5, n, 1)
    ports = np.where(short & (rng.random(n) < 0.3), _pois(rng, 4, n, 2), ports)
    return _frame("TCP", port, duration, fwd, bwd, fwd_b, bwd_b, syn, np.zeros(n), failed, srcn, ports)


def _benign_dns(rng, n):
    duration = rng.uniform(0.01, 0.25, n)
    fwd = np.where(rng.random(n) < 0.85, 1, 2)
    bwd = np.where(rng.random(n) < 0.97, 1, 2)
    fwd_b = _bytes(rng, fwd, 75, 15, 40, 300)
    bwd_b = _bytes(rng, bwd, 160, 60, 60, 900)
    qlen = np.clip(rng.normal(22, 8, n), 4, 60)
    long_names = rng.random(n) < 0.08          # CDN / tracking domains with long names
    qlen = np.where(long_names, np.clip(rng.normal(52, 12, n), 25, 100), qlen)
    failed = rng.beta(1, 40, n)
    srcn = _pois(rng, 6, n, 1)
    busy = rng.random(n) < 0.03                # resolvers / busy hosts
    srcn = np.where(busy, _pois(rng, 30, n, 8), srcn)
    bulk = rng.random(n) < 0.03                # zone transfers / DNSSEC / large TXT answers
    fwd = np.where(bulk, _pois(rng, 25, n, 8), fwd)
    bwd = np.where(bulk, _pois(rng, 35, n, 10), bwd)
    duration = np.where(bulk, rng.uniform(0.5, 4.0, n), duration)
    fwd_b = np.where(bulk, _bytes(rng, fwd, 80, 15, 40, 300), fwd_b)
    bwd_b = np.where(bulk, _bytes(rng, bwd, 700, 250, 100, 1500), bwd_b)
    return _frame("UDP", np.full(n, 53), duration, fwd, bwd, fwd_b, bwd_b, np.zeros(n),
                  qlen, failed, srcn, np.ones(n))


def _benign_other(rng, n):
    port = rng.choice([22, 25, 587, 123, 3306, 3389, 5060, 993, 445, 1194, 5432],
                      size=n, p=[0.16, 0.10, 0.08, 0.10, 0.10, 0.06, 0.08, 0.10, 0.08, 0.07, 0.07])
    proto = np.where(np.isin(port, [123, 5060, 1194]), "UDP", "TCP")
    duration = np.clip(rng.lognormal(0.0, 1.3, n), 0.02, 300)
    fwd = _pois(rng, 15, n, 2)
    bwd = _pois(rng, 12, n, 2)
    fwd_b = _bytes(rng, fwd, 300, 150, 60, 1500)
    bwd_b = _bytes(rng, bwd, 350, 180, 60, 1500)
    syn = np.where(proto == "TCP", 1.0 / fwd, 0.0) + rng.normal(0, 0.02, n)
    failed = rng.beta(1, 25, n)
    srcn = _pois(rng, 2, n, 1)
    busy = rng.random(n) < 0.03                # e.g. a legitimate backup / sync job
    srcn = np.where(busy, _pois(rng, 35, n, 10), srcn)
    longs = rng.random(n) < 0.15               # long interactive sessions / transfers (SSH, DB, VPN, mail sync)
    fwd = np.where(longs, _pois(rng, 60, n, 20), fwd)
    bwd = np.where(longs, _pois(rng, 55, n, 20), bwd)
    duration = np.where(longs, rng.uniform(5.0, 120.0, n), duration)
    fwd_b = np.where(longs, _bytes(rng, fwd, 260, 120, 60, 1500), fwd_b)
    bwd_b = np.where(longs, _bytes(rng, bwd, 520, 300, 60, 1500), bwd_b)
    syn = np.where(longs & (proto == "TCP"), 1.0 / fwd, syn)
    failed = np.where(longs, rng.beta(1, 40, n), failed)
    srcn = np.where(longs, _pois(rng, 2, n, 1), srcn)
    typo = rng.random(n) < 0.05                # users mistyping passwords / flaky services
    failed = np.where(typo, rng.beta(3, 5, n), failed)
    srcn = np.where(typo, _pois(rng, 8, n, 2), srcn)
    ports = _pois(rng, 1, n, 1)
    return _frame(proto, port, duration, fwd, bwd, fwd_b, bwd_b, syn, np.zeros(n), failed, srcn, ports)


# ----------------------------------------------------------------------------- attacks
def _port_scan(rng, n):
    common = rng.choice([21, 22, 23, 25, 110, 135, 139, 445, 3306, 3389, 5900, 8000], size=n)
    port = np.where(rng.random(n) < 0.25, common, rng.integers(1, 65536, n))
    duration = rng.uniform(0.001, 0.05, n)
    fwd = rng.integers(1, 4, n)
    bwd = rng.integers(0, 2, n)
    stealth = rng.random(n) < 0.30             # slow scans touch fewer ports per window
    ports = np.where(stealth, _pois(rng, 6, n, 3), _pois(rng, 120, n, 30))
    srcn = np.where(stealth, _pois(rng, 12, n, 4), _pois(rng, 180, n, 30))
    syn = np.where(stealth, rng.beta(5, 2, n), rng.uniform(0.85, 1.0, n))
    failed = np.where(stealth, rng.beta(4, 4, n), rng.beta(8, 2, n))
    return _frame("TCP", port, duration, fwd, bwd, fwd * rng.uniform(44, 60, n), bwd * 40.0,
                  syn, np.zeros(n), failed, srcn, ports)


def _syn_flood(rng, n):
    port = rng.choice([80, 443, 8080, 22, 3389], size=n, p=[0.35, 0.35, 0.10, 0.10, 0.10])
    fwd = _pois(rng, 300, n, 60)
    low_rate = rng.random(n) < 0.22            # low-rate sources (harder to spot)
    fwd = np.where(low_rate, _pois(rng, 8, n, 2), fwd)
    bwd = _pois(rng, 3, n)
    duration = np.where(low_rate, rng.uniform(0.05, 1.0, n), rng.uniform(0.2, 2.0, n))
    syn = np.where(low_rate, rng.beta(8, 2.5, n), rng.beta(30, 1.5, n))
    failed = np.where(low_rate, rng.beta(3, 4, n), rng.beta(5, 3, n))
    return _frame("TCP", port, duration, fwd, bwd, _bytes(rng, fwd, 60, 6, 40, 100), bwd * 60.0,
                  syn, np.zeros(n), failed, _pois(rng, 6, n, 1), rng.integers(1, 3, n))


def _dns_tunnel(rng, n):
    fwd = _pois(rng, 3, n, 1)
    bwd = fwd.copy()
    slow = rng.random(n) < 0.28                # low-and-slow tunnelling
    qlen = np.where(slow, np.clip(rng.normal(54, 10, n), 35, 120), np.clip(rng.normal(95, 25, n), 45, 250))
    srcn = np.where(slow, _pois(rng, 9, n, 2), _pois(rng, 35, n, 5))
    return _frame("UDP", np.full(n, 53), rng.uniform(0.05, 1.0, n), fwd, bwd,
                  _bytes(rng, fwd, 190, 30, 80, 600), _bytes(rng, bwd, 300, 80, 80, 900),
                  np.zeros(n), qlen, rng.beta(1, 15, n), srcn, np.ones(n))


def _dns_flood(rng, n):
    low = rng.random(n) < 0.18                 # low-rate floods overlap with bulk benign DNS
    fwd = np.where(low, _pois(rng, 22, n, 8), _pois(rng, 150, n, 30))
    bwd = np.where(low, _pois(rng, 30, n, 8), _pois(rng, 150, n, 30))
    return _frame("UDP", np.full(n, 53), rng.uniform(0.3, 3.0, n), fwd, bwd,
                  _bytes(rng, fwd, 70, 8, 40, 200), _bytes(rng, bwd, 900, 200, 200, 1500),
                  np.zeros(n), np.clip(rng.normal(30, 8, n), 8, 70), rng.beta(1, 12, n),
                  _pois(rng, 8, n, 2), np.ones(n))


def _web_attack(rng, n):
    port = rng.choice([80, 443, 8080], size=n, p=[0.45, 0.45, 0.10])
    fwd = _pois(rng, 40, n, 10)
    bwd = _pois(rng, 35, n, 10)
    stealth = rng.random(n) < 0.30
    failed = np.where(stealth, rng.beta(2, 7, n), rng.beta(6, 4, n))
    srcn = np.where(stealth, _pois(rng, 12, n, 3), _pois(rng, 50, n, 10))
    return _frame("TCP", port, np.clip(rng.lognormal(-0.5, 0.6, n), 0.05, 20), fwd, bwd,
                  _bytes(rng, fwd, 520, 120), _bytes(rng, bwd, 300, 100),
                  rng.uniform(0.0, 0.1, n), np.zeros(n), failed, srcn, np.ones(n))


def _ssh_bruteforce(rng, n):
    port = np.where(rng.random(n) < 0.95, 22, 3389)
    fwd = _pois(rng, 18, n, 8)
    bwd = _pois(rng, 16, n, 8)
    slow = rng.random(n) < 0.25                # slow brute force: spread over time, fewer failures per window
    failed = np.where(slow, rng.beta(3, 5, n), rng.beta(8, 2, n))
    srcn = np.where(slow, _pois(rng, 10, n, 4), _pois(rng, 60, n, 8))
    return _frame("TCP", port, np.clip(rng.lognormal(0.8, 0.3, n), 0.3, 30), fwd, bwd,
                  _bytes(rng, fwd, 110, 25, 60, 300), _bytes(rng, bwd, 110, 25, 60, 300),
                  1.0 / fwd + rng.normal(0, 0.02, n), np.zeros(n), failed, srcn, np.ones(n))


_BENIGN = {"web": _benign_web, "dns": _benign_dns, "other": _benign_other}
_ATTACK = {
    "port_scan": _port_scan, "syn_flood": _syn_flood, "dns_tunnel": _dns_tunnel,
    "web_attack": _web_attack, "ssh_bruteforce": _ssh_bruteforce, "dns_flood": _dns_flood,
}


def _to_df(parts: dict, label: str) -> pd.DataFrame:
    df = pd.DataFrame(parts)
    df["label"] = label
    return df[RAW_COLUMNS + ["label"]]


def _apply_overlap(df: pd.DataFrame, rng: np.random.Generator, evasive: float, anomaly: float) -> pd.DataFrame:
    """Inject irreducible class overlap so detection is not trivially perfect.

    * ``evasive`` - share of attack flows whose flow-level features look exactly like benign
      traffic of the same type (e.g. a very slow, well-behaved attacker): they can only be missed.
    * ``anomaly`` - share of benign flows that look like attacks (authorised scanners, load
      tests, misconfigured clients): they can only raise false alarms.
    """
    if evasive <= 0 and anomaly <= 0:
        return df
    df = df.copy()
    port = df["dst_port"].to_numpy()
    is_web = (df["protocol"].to_numpy() == "TCP") & np.isin(port, list(_WEB_PORTS))
    ptype = np.where(port == 53, "dns", np.where(is_web, "web", "other"))
    is_attack = (df["label"] != "benign").to_numpy()
    swap_eva = is_attack & (rng.random(len(df)) < evasive)
    swap_ano = ~is_attack & (rng.random(len(df)) < anomaly)
    feat_cols = [c for c in RAW_COLUMNS if c not in ("protocol", "dst_port")]
    attack_like = {"web": ["web_attack", "syn_flood"], "dns": ["dns_flood", "dns_tunnel"],
                   "other": ["ssh_bruteforce", "port_scan"]}
    new_vals = {c: df[c].to_numpy().copy() for c in feat_cols}
    for t in ("web", "dns", "other"):
        idx = np.flatnonzero(swap_eva & (ptype == t))
        if len(idx):
            src = _to_df(_BENIGN[t](rng, len(idx)), "benign")
            for c in feat_cols:
                new_vals[c][idx] = src[c].to_numpy()
        idx = np.flatnonzero(swap_ano & (ptype == t))
        if len(idx):
            kinds = rng.choice(attack_like[t], size=len(idx))
            for k in attack_like[t]:
                sel = idx[kinds == k]
                if len(sel):
                    src = _to_df(_ATTACK[k](rng, len(sel)), k)
                    for c in feat_cols:
                        new_vals[c][sel] = src[c].to_numpy()
    for c in feat_cols:
        df[c] = new_vals[c]
    return df


# ----------------------------------------------------------------------------- public API
def sample_class(label: str, n: int, rng: np.random.Generator, benign_mix: dict | None = None) -> pd.DataFrame:
    """Sample ``n`` flows of one label.  ``benign`` is drawn from the web/dns/other mix."""
    if n <= 0:
        return pd.DataFrame(columns=RAW_COLUMNS + ["label"])
    if label == "benign":
        mix = benign_mix or {"web": 0.5, "dns": 0.25, "other": 0.25}
        kinds = rng.choice(list(mix), size=n, p=np.array(list(mix.values())) / sum(mix.values()))
        frames = [_to_df(_BENIGN[k](rng, int((kinds == k).sum())), "benign") for k in mix]
        return pd.concat(frames, ignore_index=True)
    return _to_df(_ATTACK[label](rng, n), label)


def generate_labeled(n: int, seed: int, attack_share: float = 0.40, benign_mix: dict | None = None,
                     evasive: float = 0.0, anomaly: float = 0.0) -> pd.DataFrame:
    """Labelled flows for model training/testing, shuffled, with ``ts`` spread over n/100 s."""
    rng = np.random.default_rng(seed)
    n_attack = int(round(n * attack_share))
    per_attack = np.full(len(ATTACK_TYPES), n_attack // len(ATTACK_TYPES))
    per_attack[: n_attack - per_attack.sum()] += 1
    frames = [sample_class("benign", n - n_attack, rng, benign_mix)]
    frames += [sample_class(a, int(k), rng) for a, k in zip(ATTACK_TYPES, per_attack)]
    df = pd.concat(frames, ignore_index=True)
    df = _apply_overlap(df, rng, evasive, anomaly)
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    df.insert(0, "ts", np.sort(rng.uniform(0, max(n / 100.0, 1.0), len(df))))
    return df


def _segments(duration: float, crowds: list[dict]) -> list[tuple[float, float, float]]:
    """Split [0, duration] at flash-crowd edges -> (start, end, rate multiplier)."""
    edges = sorted({0.0, float(duration), *[float(c["start"]) for c in crowds], *[float(c["end"]) for c in crowds]})
    edges = [e for e in edges if 0.0 <= e <= duration]
    segs = []
    for a, b in zip(edges[:-1], edges[1:]):
        mult = 1.0
        for c in crowds:
            if c["start"] <= a and b <= c["end"]:
                mult *= float(c["multiplier"])
        segs.append((a, b, mult))
    return segs


def generate_scenario(cfg: dict, seed: int | None = None) -> pd.DataFrame:
    """Time-stamped scenario: benign background + flash crowd + attack campaigns."""
    d = cfg["data"]
    seed = cfg["seed"] if seed is None else seed
    rng = np.random.default_rng(seed)
    T = float(d["scenario_seconds"])
    frames = []

    # benign background, one non-homogeneous Poisson process per traffic type
    for kind, share in d["benign_mix"].items():
        crowds = [c for c in d.get("flash_crowds", []) if c["type"] == kind]
        for a, b, mult in _segments(T, crowds):
            count = rng.poisson(d["base_rate"] * share * mult * (b - a))
            if count == 0:
                continue
            df = _to_df(_BENIGN[kind](rng, count), "benign")
            df.insert(0, "ts", rng.uniform(a, b, count))
            frames.append(df)

    # attack campaigns
    for camp in d["campaigns"]:
        a, b = float(camp["start"]), min(float(camp["end"]), T)
        count = rng.poisson(float(camp["rate"]) * (b - a))
        if count == 0:
            continue
        df = _to_df(_ATTACK[camp["kind"]](rng, count), camp["kind"])
        df.insert(0, "ts", rng.uniform(a, b, count))
        frames.append(df)

    out = pd.concat(frames, ignore_index=True)
    out = _apply_overlap(out, rng, float(d.get("evasive_attack_rate", 0.0)), float(d.get("benign_anomaly_rate", 0.0)))
    out = out.sort_values("ts").reset_index(drop=True)
    out.insert(0, "flow_id", np.arange(len(out)))
    return out
