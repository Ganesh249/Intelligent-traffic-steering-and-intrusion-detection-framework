#!/usr/bin/env python3
"""Re-draw the report figures from results/metrics.json (no re-simulation needed)."""
import _bootstrap  # noqa: F401
import sys

from tsids.config import resolve_path
from tsids.evaluation import load_results
from tsids.plots import all_figures


def main() -> None:
    res = load_results()
    if res is None:
        sys.exit("results/metrics.json not found - run `python scripts/run_evaluation.py` first")
    for p in all_figures(res, resolve_path("results/figures")):
        print("figure ->", p)


if __name__ == "__main__":
    main()
