#!/usr/bin/env python3
"""Generate synthetic flow data and save it as CSV (Stage 1 input).

Examples
    python scripts/generate_data.py --kind scenario --seed 11 --out data/scenario_seed11.csv
    python scripts/generate_data.py --kind labeled  --flows 20000 --out data/labeled.csv
"""
import _bootstrap  # noqa: F401
import argparse

from tsids.config import load_config, resolve_path
from tsids.generator import generate_labeled, generate_scenario


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    ap.add_argument("--kind", choices=["scenario", "labeled"], default="scenario",
                    help="scenario = time-stamped replay with attack campaigns; labeled = shuffled training-style set")
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--flows", type=int, default=20000, help="number of flows (labeled only)")
    ap.add_argument("--out", default="data/flows.csv")
    a = ap.parse_args()

    cfg = load_config(a.config)
    d = cfg["data"]
    seed = cfg["seed"] if a.seed is None else a.seed
    if a.kind == "scenario":
        df = generate_scenario(cfg, seed)
    else:
        df = generate_labeled(a.flows, seed, d["attack_share"], d["benign_mix"],
                              d.get("evasive_attack_rate", 0.0), d.get("benign_anomaly_rate", 0.0))
    out = resolve_path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out, index=False)
    print(f"wrote {len(df):,} flows -> {out}")
    print(df["label"].value_counts().to_string())


if __name__ == "__main__":
    main()
