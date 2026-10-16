#!/usr/bin/env python3
"""Train the ML threat model on synthetic labelled flows and save it to artifacts/."""
import _bootstrap  # noqa: F401
import argparse
import json

from tsids.config import load_config, resolve_path
from tsids.pipeline import train_model


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", default=None)
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--out", default=None, help="model path (default: model.path from the config)")
    a = ap.parse_args()

    cfg = load_config(a.config)
    model, test = train_model(cfg, a.seed)
    out = resolve_path(a.out or cfg["model"]["path"])
    model.save(out)
    m = model.evaluate(test)
    b = m["binary"]
    print(f"saved model -> {out}")
    print(f"held-out set: {len(test):,} flows | 7-class accuracy {m['accuracy']:.4f}")
    print(f"attack-vs-benign: precision {b['precision']:.4f}  recall {b['recall']:.4f}  "
          f"F1 {b['f1']:.4f}  FPR {b['false_positive_rate']:.4f}")
    print("per-class F1:", json.dumps({k: round(v["f1"], 3) for k, v in m["per_class"].items()}))
    print("top features:", ", ".join(list(model.feature_importance())[:6]))


if __name__ == "__main__":
    main()
