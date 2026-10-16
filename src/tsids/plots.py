"""Matplotlib figures for the report (saved to results/figures)."""
from __future__ import annotations

import textwrap
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from .policy import STRATEGIES, STRATEGY_LABELS  # noqa: E402

COLORS = {
    "single_node": "#9aa5b1", "type_static": "#c9a227", "round_robin": "#d9822b",
    "least_loaded": "#3f8fd2", "policy": "#0f9d8a",
}
INK, GRID = "#1b2a3a", "#e3e8ee"
SHORT = {"single_node": "Single node", "type_static": "Static type map", "round_robin": "Round-robin",
         "least_loaded": "Least-loaded", "policy": "Policy engine"}


def _style(ax):
    ax.set_facecolor("white")
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#b8c2cc")
    ax.tick_params(colors=INK, labelsize=9)


def _order(res):
    return [s for s in STRATEGIES if s in res["strategies"]]


def _bar(ax, res, metric, title, ylabel, fmt="{:.1f}"):
    strats = _order(res)
    vals = [res["strategies"][s]["metrics"][metric]["mean"] for s in strats]
    errs = [res["strategies"][s]["metrics"][metric]["std"] for s in strats]
    bars = ax.bar(range(len(strats)), vals, yerr=errs, capsize=3, color=[COLORS[s] for s in strats],
                  error_kw={"ecolor": INK, "lw": 1})
    ax.set_xticks(range(len(strats)))
    ax.set_xticklabels([textwrap.fill(SHORT[s], 11) for s in strats], fontsize=8)
    ax.set_title(title, loc="left", fontsize=11, color=INK, fontweight="bold")
    ax.set_ylabel(ylabel, fontsize=9, color=INK)
    top = max(vals) if max(vals) > 0 else 1
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v + top * 0.02, fmt.format(v), ha="center", fontsize=8, color=INK)
    _style(ax)


def strategy_comparison(res: dict, out: Path) -> Path:
    fig, axes = plt.subplots(2, 3, figsize=(15, 8))
    _bar(axes[0, 0], res, "drop_rate_pct", "Dropped flows", "% of flows")
    _bar(axes[0, 1], res, "p95_latency_ms", "95th-percentile analysis latency", "ms", "{:.0f}")
    _bar(axes[0, 2], res, "high_risk_inspected_pct", "High-risk flows inspected by IDS", "% of HIGH-risk flows")
    _bar(axes[1, 0], res, "attack_dropped_pct", "Attack flows dropped (never analysed)", "% of attack flows")
    _bar(axes[1, 1], res, "overload_time_pct", "Time with an overloaded endpoint", "% of node-time at >=80% queue")
    _bar(axes[1, 2], res, "jain_index", "Load balance (Jain's fairness index)", "1.0 = perfectly even", "{:.2f}")
    fig.suptitle("Steering strategy comparison (mean +/- std over %d scenarios)" % len(res["seeds"]),
                 x=0.01, ha="left", fontsize=13, color=INK, fontweight="bold")
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    out = Path(out); out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=140, facecolor="white"); plt.close(fig)
    return out


def utilization_timelines(res: dict, out: Path) -> Path:
    strats = [s for s in ("single_node", "round_robin", "least_loaded", "policy") if s in res["strategies"]]
    fig, axes = plt.subplots(len(strats), 1, figsize=(13, 2.6 * len(strats)), sharex=True)
    axes = np.atleast_1d(axes)
    kind_color = {"ids": "#7a5af8", "web": "#3f8fd2", "dns": "#c9962b"}
    for ax, s in zip(axes, strats):
        tl = res["strategies"][s]["timeline"]
        t = tl["t"]
        for ep in res["strategies"][s]["endpoints"]:
            ax.plot(t, np.array(tl["occ"][ep["id"]]) * 100, color=kind_color[ep["kind"]], lw=1.4,
                    alpha=0.95 if ep["id"].endswith("1") else 0.55, label=ep["id"])
        ax.axhline(80, color="#b8c2cc", lw=1, ls="--")
        ax.set_ylim(0, 105)
        ax.set_ylabel("queue %", fontsize=9, color=INK)
        ax.set_title(STRATEGY_LABELS[s], loc="left", fontsize=10, color=INK, fontweight="bold")
        _style(ax)
    axes[0].legend(ncol=6, fontsize=8, frameon=False, loc="upper right")
    axes[-1].set_xlabel("simulated time (s)", fontsize=9, color=INK)
    fig.tight_layout()
    out = Path(out); out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=140, facecolor="white"); plt.close(fig)
    return out


def confusion_matrix_fig(res: dict, out: Path) -> Path:
    det = res["detection"]["model_test"]
    labels, cm = det["labels"], np.array(det["confusion_matrix"], dtype=float)
    norm = cm / cm.sum(axis=1, keepdims=True).clip(min=1)
    fig, ax = plt.subplots(figsize=(7.5, 6.5))
    im = ax.imshow(norm, cmap="GnBu", vmin=0, vmax=1)
    ax.set_xticks(range(len(labels))); ax.set_yticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=40, ha="right", fontsize=8)
    ax.set_yticklabels(labels, fontsize=8)
    for i in range(len(labels)):
        for j in range(len(labels)):
            ax.text(j, i, f"{norm[i, j]:.2f}", ha="center", va="center", fontsize=8,
                    color="white" if norm[i, j] > 0.55 else INK)
    ax.set_xlabel("predicted", fontsize=9); ax.set_ylabel("actual", fontsize=9)
    ax.set_title("Threat-model confusion matrix (row-normalised, held-out set)", loc="left", fontsize=11,
                 fontweight="bold", color=INK)
    fig.colorbar(im, ax=ax, fraction=0.046)
    fig.tight_layout()
    out = Path(out); out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=140, facecolor="white"); plt.close(fig)
    return out


def risk_distribution(res: dict, out: Path) -> Path:
    rows = res["detection"]["risk_by_label"]
    rows = sorted(rows, key=lambda r: r["mean"])
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.barh([r["label"] for r in rows], [r["mean"] for r in rows],
            color=["#9aa5b1" if r["label"] == "benign" else "#d64545" for r in rows])
    ax.axvline(35, color="#c9a227", ls="--", lw=1); ax.axvline(70, color="#d64545", ls="--", lw=1)
    ax.set_xlabel("mean risk score", fontsize=9); ax.set_xlim(0, 100)
    ax.set_title("Mean risk score by true class", loc="left", fontsize=11, fontweight="bold", color=INK)
    for i, r in enumerate(rows):
        ax.text(r["mean"] + 1, i, f"{r['mean']:.0f}", va="center", fontsize=8, color=INK)
    _style(ax); ax.grid(axis="x", color=GRID); ax.grid(axis="y", visible=False)
    fig.tight_layout()
    out = Path(out); out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=140, facecolor="white"); plt.close(fig)
    return out


def load_sweep_fig(res: dict, out: Path) -> Path | None:
    sw = res.get("load_sweep")
    if not sw:
        return None
    mults = sw["multipliers"]
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.4))
    panels = [("drop_rate_pct", "Dropped flows (%)"), ("high_risk_inspected_pct", "HIGH-risk flows inspected by IDS (%)"),
              ("p95_latency_ms", "p95 analysis latency (ms)")]
    for ax, (metric, title) in zip(axes, panels):
        for strat, data in sw["strategies"].items():
            ys = [point[metric]["mean"] for point in data]
            ax.plot(mults, ys, marker="o", ms=4, lw=2.2 if strat == "policy" else 1.4, color=COLORS[strat],
                    label=SHORT[strat], zorder=3 if strat == "policy" else 2)
        ax.set_title(title, loc="left", fontsize=11, color=INK, fontweight="bold")
        ax.set_xlabel("offered load (x baseline traffic)", fontsize=9, color=INK)
        _style(ax)
    axes[0].legend(fontsize=8, frameon=False)
    fig.tight_layout()
    out = Path(out); out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=140, facecolor="white"); plt.close(fig)
    return out


def all_figures(res: dict, outdir: str | Path) -> list[Path]:
    outdir = Path(outdir)
    figs = [
        strategy_comparison(res, outdir / "strategy_comparison.png"),
        utilization_timelines(res, outdir / "utilization_timelines.png"),
        confusion_matrix_fig(res, outdir / "confusion_matrix.png"),
        risk_distribution(res, outdir / "risk_by_class.png"),
        load_sweep_fig(res, outdir / "load_sweep.png"),
    ]
    return [f for f in figs if f is not None]
