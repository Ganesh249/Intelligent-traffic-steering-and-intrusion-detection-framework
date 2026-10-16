#!/usr/bin/env python3
"""Replay one traffic scenario through a steering strategy and print the metrics.

Example
    python scripts/run_simulation.py --strategy policy --seed 11 --save-db
"""
import _bootstrap  # noqa: F401
import argparse

from tsids.config import load_config, resolve_path
from tsids.generator import generate_scenario
from tsids.pipeline import load_or_train_model, score_flows
from tsids.policy import STRATEGIES, STRATEGY_LABELS
from tsids.simulator import run_strategy
from tsids.storage import Database


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", default=None)
    ap.add_argument("--strategy", choices=STRATEGIES, default="policy")
    ap.add_argument("--seed", type=int, default=11)
    ap.add_argument("--save-db", action="store_true", help="store decisions + utilisation in the SQLite database")
    ap.add_argument("--decisions-csv", default=None, help="also write the decision log to this CSV file")
    a = ap.parse_args()

    cfg = load_config(a.config)
    model = load_or_train_model(cfg)
    scored = score_flows(generate_scenario(cfg, a.seed), model, cfg)
    res = run_strategy(scored, a.strategy, cfg)

    m = res.metrics
    print(f"strategy: {STRATEGY_LABELS[a.strategy]}   seed: {a.seed}   flows: {m['flows']:,}")
    for k in ("drop_rate_pct", "mean_latency_ms", "p95_latency_ms", "high_risk_inspected_pct",
              "attack_dropped_pct", "overload_time_pct", "peak_occupancy_pct", "jain_index", "mean_util_pct"):
        print(f"  {k:26s} {m[k]:10.2f}")
    print("per-endpoint:")
    for e in res.endpoints:
        print(f"  {e['id']:6s} processed {e['processed']:6d}  dropped {e['dropped']:6d}  util {e['mean_util']:.0%}")

    if a.decisions_csv:
        p = resolve_path(a.decisions_csv); p.parent.mkdir(parents=True, exist_ok=True)
        res.decisions.to_csv(p, index=False); print(f"decision log -> {p}")
    if a.save_db:
        db = Database(resolve_path(cfg["storage"]["db_path"]))
        run_id = db.new_run(a.strategy, a.seed, "offline")
        db.insert_decisions(run_id, res.decisions.to_dict("records"))
        db.insert_samples(run_id, res.timeline)
        db.finish_run(run_id, "finished", m)
        print(f"stored as run #{run_id} in {db.path}")


if __name__ == "__main__":
    main()
