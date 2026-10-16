"""Stages 4-6 offline: replay a scored scenario through a steering strategy and measure it."""
from __future__ import annotations

import math
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from .engine import SteeringEngine


@dataclass
class SimResult:
    strategy: str
    decisions: pd.DataFrame
    timeline: list[dict]            # one entry per bucket: t, occupancy and busy fraction per endpoint
    endpoints: list[dict]           # final per-endpoint counters + mean utilisation
    metrics: dict = field(default_factory=dict)


def run_strategy(scored: pd.DataFrame, strategy: str, cfg: dict, duration: float | None = None) -> SimResult:
    """Run every flow of ``scored`` (sorted by ``ts``) through ``strategy``."""
    engine = SteeringEngine(cfg, strategy)
    bs = engine.bucket_s
    T = float(duration if duration is not None else cfg["data"]["scenario_seconds"])
    decisions: list[dict] = []
    timeline: list[dict] = []
    next_bucket = 0                                   # index of the next bucket to close

    def close_buckets(upto_t: float):
        nonlocal next_bucket
        while (next_bucket + 1) * bs <= upto_t:
            end = (next_bucket + 1) * bs
            timeline.append({
                "t": end,
                "occ": {e.id: round(e.load(end), 4) for e in engine.endpoints},
                "busy": {e.id: round(e.busy_fraction(next_bucket), 4) for e in engine.endpoints},
            })
            next_bucket += 1

    for flow in scored.to_dict("records"):
        close_buckets(flow["ts"])
        decisions.append(engine.process(flow))
    close_buckets(T)

    dec = pd.DataFrame(decisions)
    result = SimResult(strategy, dec, timeline, [])
    result.endpoints = _endpoint_summary(engine, T)
    result.metrics = compute_metrics(dec, timeline, result.endpoints, cfg)
    return result


def _endpoint_summary(engine: SteeringEngine, T: float) -> list[dict]:
    out = []
    for e in engine.endpoints:
        out.append({
            "id": e.id, "kind": e.kind, "rate": e.rate,
            "processed": e.processed, "dropped": e.dropped,
            "mean_util": min(1.0, e.service_time / T) if T > 0 else 0.0,
        })
    return out


def jain_index(values) -> float:
    """Jain's fairness index: 1.0 = perfectly even, 1/n = one node does everything."""
    v = np.asarray(values, dtype=float)
    if len(v) == 0 or np.allclose(v, 0):
        return 1.0
    return float(v.sum() ** 2 / (len(v) * (v ** 2).sum()))


def compute_metrics(dec: pd.DataFrame, timeline: list[dict], endpoints: list[dict], cfg: dict) -> dict:
    thr = float(cfg["policy"]["overload_threshold"])
    n = len(dec)
    accepted = dec[~dec["dropped"]]
    lat_ms = pd.to_numeric(accepted["latency"]).to_numpy(dtype=float) * 1000.0
    attacks = dec[dec["label"] != "benign"]
    high = dec[dec["band"] == "HIGH"]

    def pct(num, den):
        return float(100.0 * num / den) if den else 0.0

    occ = np.array([[b["occ"][e["id"]] for e in endpoints] for b in timeline]) if timeline else np.zeros((1, 1))
    mean_utils = [e["mean_util"] for e in endpoints]
    inspected = lambda d: ((d["endpoint_kind"] == "ids") & (~d["dropped"])).sum()  # noqa: E731

    return {
        "flows": int(n),
        "dropped": int(dec["dropped"].sum()),
        "drop_rate_pct": pct(dec["dropped"].sum(), n),
        "mean_latency_ms": float(lat_ms.mean()) if len(lat_ms) else 0.0,
        "p95_latency_ms": float(np.percentile(lat_ms, 95)) if len(lat_ms) else 0.0,
        "p99_latency_ms": float(np.percentile(lat_ms, 99)) if len(lat_ms) else 0.0,
        "high_risk_flows": int(len(high)),
        "high_risk_inspected_pct": pct(inspected(high), len(high)),
        "attack_flows": int(len(attacks)),
        "attack_inspected_pct": pct(inspected(attacks), len(attacks)),
        "attack_dropped_pct": pct(attacks["dropped"].sum(), len(attacks)),
        "peak_occupancy_pct": float(100.0 * occ.max()),
        "overload_time_pct": float(100.0 * (occ >= thr).mean()),
        "jain_index": jain_index(mean_utils),
        "mean_util_pct": float(100.0 * np.mean(mean_utils)),
        "max_util_pct": float(100.0 * np.max(mean_utils)),
    }


def detection_summary(scored: pd.DataFrame) -> dict:
    """Detection quality of the three detectors on a scored, labelled frame.

    rules  : rule_score >= 0.5      ml : predicted label != benign      hybrid : band != LOW
    """
    truth = (scored["label"] != "benign").to_numpy()

    def prf(pred):
        pred = np.asarray(pred, dtype=bool)
        tp = int((truth & pred).sum()); fp = int((~truth & pred).sum())
        fn = int((truth & ~pred).sum()); tn = int((~truth & ~pred).sum())
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / (tp + fn) if tp + fn else 0.0
        return {"precision": p, "recall": r, "f1": 2 * p * r / (p + r) if p + r else 0.0,
                "fpr": fp / (fp + tn) if fp + tn else 0.0, "tp": tp, "fp": fp, "fn": fn, "tn": tn}

    return {
        "rules_only": prf(scored["rule_score"] >= 0.5),
        "ml_only": prf(scored["pred_label"] != "benign"),
        "hybrid_risk": prf(scored["band"] != "LOW"),
    }


def aggregate(results: list[dict]) -> dict:
    """Mean and standard deviation of every numeric metric across several runs."""
    keys = results[0].keys()
    out = {}
    for k in keys:
        vals = np.array([r[k] for r in results], dtype=float)
        out[k] = {"mean": float(vals.mean()), "std": float(vals.std(ddof=0))}
    return out
