"""Strategy comparison and detection evaluation (Review-3 results).

``run_evaluation`` replays several independent traffic scenarios through every steering
strategy and returns mean +/- std for each metric, plus utilisation timelines of the first
scenario for plotting.  The result is JSON-serialisable and is what the dashboard's
Evaluation tab renders.
"""
from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from .config import resolve_path
from .generator import generate_scenario
from .pipeline import make_labeled_sets, score_flows
from .policy import STRATEGIES, STRATEGY_LABELS
from .simulator import aggregate, detection_summary, run_strategy

RESULTS_PATH = "results/metrics.json"


def _scaled_cfg(cfg: dict, mult: float) -> dict:
    """Copy of ``cfg`` with all traffic (benign background and attack campaigns) scaled by ``mult``."""
    c = copy.deepcopy(cfg)
    c["data"]["base_rate"] = cfg["data"]["base_rate"] * mult
    for camp in c["data"]["campaigns"]:
        camp["rate"] = camp["rate"] * mult
    return c


def run_load_sweep(cfg: dict, model, multipliers: list[float], seeds: list[int], strategies: list[str]) -> dict:
    """Re-run the comparison at several offered-load levels (x baseline traffic)."""
    out: dict[str, list] = {s: [] for s in strategies}      # per strategy: one aggregate per multiplier
    for m in multipliers:
        scfg = _scaled_cfg(cfg, m)
        scored = [score_flows(generate_scenario(scfg, s), model, cfg) for s in seeds]
        for strat in strategies:
            out[strat].append(aggregate([run_strategy(sc, strat, cfg).metrics for sc in scored]))
    return {"multipliers": multipliers, "seeds": seeds, "strategies": out}


def run_evaluation(cfg: dict, model, seeds: list[int] | None = None, strategies: list[str] | None = None,
                   write: bool = True, sweep: bool = True) -> dict:
    seeds = list(seeds or cfg["simulation"]["eval_seeds"])
    strategies = list(strategies or cfg["simulation"]["strategies"])

    scored = {s: score_flows(generate_scenario(cfg, s), model, cfg) for s in seeds}

    per_strategy: dict[str, dict] = {}
    for strat in strategies:
        runs = [run_strategy(scored[s], strat, cfg) for s in seeds]
        first = runs[0]
        per_strategy[strat] = {
            "label": STRATEGY_LABELS[strat],
            "metrics": aggregate([r.metrics for r in runs]),
            "per_seed": [r.metrics for r in runs],
            "endpoints": first.endpoints,
            "timeline": {
                "t": [b["t"] for b in first.timeline],
                "occ": {e["id"]: [b["occ"][e["id"]] for b in first.timeline] for e in first.endpoints},
                "busy": {e["id"]: [b["busy"][e["id"]] for b in first.timeline] for e in first.endpoints},
            },
        }

    # ---- detection quality: held-out labelled set (ML only) + scenario (rules / ML / hybrid)
    _, test = make_labeled_sets(cfg)
    ml_test = model.evaluate(test)
    scen = [detection_summary(scored[s]) for s in seeds]
    detection_scenarios = {
        det: aggregate([sc[det] for sc in scen]) for det in ("rules_only", "ml_only", "hybrid_risk")
    }

    first_scored = scored[seeds[0]]
    risk_by_label = (first_scored.groupby("label")["risk"].agg(["mean", "min", "max", "count"])
                     .round(2).reset_index().to_dict("records"))
    band_by_label = pd.crosstab(first_scored["label"], first_scored["band"]).to_dict("index")

    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "seeds": seeds,
        "scenario_flows": int(len(first_scored)),
        "strategies": per_strategy,
        "detection": {
            "model_test": ml_test,
            "scenario": detection_scenarios,
            "risk_by_label": risk_by_label,
            "band_by_label": band_by_label,
            "feature_importance": model.feature_importance(),
        },
    }
    if sweep:
        sw = cfg["simulation"].get("load_sweep", {})
        result["load_sweep"] = run_load_sweep(cfg, model, list(sw.get("multipliers", [0.5, 1.0, 1.5, 2.0, 3.0])),
                                              list(sw.get("seeds", seeds[:2])), strategies)
    if write:
        path = resolve_path(RESULTS_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def load_results(path: str | Path | None = None) -> dict | None:
    p = resolve_path(path or RESULTS_PATH)
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


__all__ = ["run_evaluation", "load_results", "STRATEGIES"]
