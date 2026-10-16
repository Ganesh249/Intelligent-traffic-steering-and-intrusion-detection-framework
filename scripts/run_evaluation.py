#!/usr/bin/env python3
"""Full evaluation: strategy comparison, load sweep, detection quality, figures.

Writes results/metrics.json (read by the dashboard's Evaluation tab) and results/figures/*.png.
"""
import _bootstrap  # noqa: F401
import argparse
import time

from tsids.config import load_config, resolve_path
from tsids.evaluation import run_evaluation
from tsids.pipeline import load_or_train_model
from tsids.plots import all_figures
from tsids.policy import STRATEGY_LABELS


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", default=None)
    ap.add_argument("--no-sweep", action="store_true", help="skip the (slower) offered-load sweep")
    ap.add_argument("--no-figures", action="store_true")
    a = ap.parse_args()

    cfg = load_config(a.config)
    model = load_or_train_model(cfg)
    t0 = time.time()
    res = run_evaluation(cfg, model, sweep=not a.no_sweep)
    print(f"evaluated {len(res['seeds'])} scenarios x {len(res['strategies'])} strategies "
          f"in {time.time() - t0:.1f}s ({res['scenario_flows']:,} flows each)\n")

    cols = [("drop_rate_pct", "drop%"), ("p95_latency_ms", "p95 ms"), ("high_risk_inspected_pct", "HIGH->IDS%"),
            ("attack_dropped_pct", "atk drop%"), ("overload_time_pct", "overload%"), ("jain_index", "Jain")]
    print(f"{'strategy':28s}" + "".join(f"{h:>12s}" for _, h in cols))
    for s, d in res["strategies"].items():
        print(f"{STRATEGY_LABELS[s]:28s}" + "".join(f"{d['metrics'][k]['mean']:12.2f}" for k, _ in cols))

    print("\ndetection (scenario, mean over seeds)")
    for name, m in res["detection"]["scenario"].items():
        print(f"  {name:12s} precision {m['precision']['mean']:.3f}  recall {m['recall']['mean']:.3f}  "
              f"F1 {m['f1']['mean']:.3f}  FPR {m['fpr']['mean']:.3f}")

    print(f"\nresults -> {resolve_path('results/metrics.json')}")
    if not a.no_figures:
        for p in all_figures(res, resolve_path("results/figures")):
            print("figure ->", p)


if __name__ == "__main__":
    main()
