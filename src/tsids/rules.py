"""Stage 2 (part 2) - rule-based threat signatures.

Each rule is a transparent threshold test with a confidence ``weight``.  The rule
score of a flow combines all matching rules with a noisy-OR, so independent
evidence accumulates but never exceeds 1.0.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import numpy as np
import pandas as pd


@dataclass(frozen=True)
class Rule:
    name: str
    attack_type: str
    weight: float
    test: Callable[[pd.DataFrame], pd.Series]


RULES: list[Rule] = [
    Rule("syn_flood_rate", "syn_flood", 0.85,
         lambda d: (d.syn_ratio >= 0.8) & (d.pps >= 150) & (d.is_tcp == 1)),
    Rule("port_scan_wide", "port_scan", 0.90,
         lambda d: (d.distinct_ports >= 40) & (d.total_pkts <= 6)),
    Rule("port_scan_stealth", "port_scan", 0.60,
         lambda d: (d.distinct_ports >= 12) & (d.failed_ratio >= 0.6) & (d.total_pkts <= 6)),
    Rule("dns_tunnel_long_name", "dns_tunnel", 0.80,
         lambda d: (d.is_dns == 1) & (d.dns_qname_len >= 75)),
    Rule("dns_tunnel_repeat", "dns_tunnel", 0.55,
         lambda d: (d.is_dns == 1) & (d.dns_qname_len >= 55) & (d.src_flow_count >= 25)),
    Rule("dns_flood_volume", "dns_flood", 0.80,
         lambda d: (d.is_dns == 1) & (d.total_pkts >= 100)),
    Rule("dns_amplification", "dns_flood", 0.70,
         lambda d: (d.is_dns == 1) & (d.resp_ratio >= 8) & (d.total_pkts >= 40)),
    Rule("web_bruteforce", "web_attack", 0.80,
         lambda d: (d.is_web == 1) & (d.failed_ratio >= 0.45) & (d.src_flow_count >= 30)),
    Rule("admin_bruteforce", "ssh_bruteforce", 0.85,
         lambda d: (d.is_admin == 1) & (d.failed_ratio >= 0.5) & (d.src_flow_count >= 30)),
    Rule("high_failure_ratio", "generic", 0.40,
         lambda d: d.failed_ratio >= 0.7),
]


def apply_rules(df: pd.DataFrame) -> pd.DataFrame:
    """Evaluate all rules on a frame that already has the derived features.

    Returns a frame with ``rule_score`` (0..1), ``rule_hits`` (``|``-joined names)
    and ``rule_attack`` (attack type of the strongest matching rule, else ``""``).
    """
    n = len(df)
    survive = np.ones(n)                 # product of (1 - w) over matching rules
    best_w = np.zeros(n)
    best_attack = np.full(n, "", dtype=object)
    hit_names: list[list[str]] = [[] for _ in range(n)]

    for rule in RULES:
        hit = rule.test(df).to_numpy(dtype=bool)
        survive = np.where(hit, survive * (1.0 - rule.weight), survive)
        better = hit & (rule.weight > best_w)
        best_w = np.where(better, rule.weight, best_w)
        best_attack = np.where(better, rule.attack_type, best_attack)
        for i in np.flatnonzero(hit):
            hit_names[i].append(rule.name)

    return pd.DataFrame({
        "rule_score": 1.0 - survive,
        "rule_hits": ["|".join(h) for h in hit_names],
        "rule_attack": best_attack,
    }, index=df.index)
