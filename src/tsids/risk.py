"""Stage 3 - risk assessment.

risk = 100 * (w_ml * P(threat) + w_rule * rule_score + w_rate * rate_anomaly)

The three terms are all in [0, 1] and the weights sum to 1, so risk is in [0, 100].
The band (LOW / MEDIUM / HIGH) is the *security priority* used by the policy engine.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

BANDS = ["LOW", "MEDIUM", "HIGH"]


def rate_anomaly(pps: pd.Series, traffic_type: pd.Series, cfg: dict) -> pd.Series:
    """0 at/below the per-type baseline, 1 at ``rate_decades`` decades above it."""
    r = cfg["risk"]
    base = traffic_type.map(r["baseline_pps"]).astype(float)
    decades = np.log10((pps + 1.0) / (base + 1.0)) / float(r["rate_decades"])
    return decades.clip(lower=0.0, upper=1.0)


def risk_score(threat_prob, rule_score, rate_anom, cfg: dict):
    w = cfg["risk"]["weights"]
    total = w["ml"] + w["rule"] + w["rate"]
    return 100.0 * (w["ml"] * threat_prob + w["rule"] * rule_score + w["rate"] * rate_anom) / total


def risk_band(risk: pd.Series, cfg: dict) -> pd.Series:
    b = cfg["risk"]["bands"]
    return pd.Series(
        np.where(risk < b["low_max"], "LOW", np.where(risk < b["medium_max"], "MEDIUM", "HIGH")),
        index=risk.index,
    )
