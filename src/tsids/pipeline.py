"""Stages 1-3 glued together: raw flows -> classified, scored flows ready for steering."""
from __future__ import annotations

from pathlib import Path

import pandas as pd

from .config import resolve_path
from .features import add_derived
from .generator import generate_labeled
from .model import ThreatModel
from .risk import rate_anomaly, risk_band, risk_score
from .rules import apply_rules

SCORED_COLUMNS = [
    "traffic_type", "pred_label", "threat_prob", "rule_score", "rule_hits",
    "rate_anomaly", "risk", "band",
]


def score_flows(df: pd.DataFrame, model: ThreatModel, cfg: dict) -> pd.DataFrame:
    """Classify traffic, detect threats and assign a risk score/band to every flow."""
    feats = add_derived(df, cfg)
    proba = model.predict_proba(feats)
    rules = apply_rules(feats)
    out = df.copy()
    out["traffic_type"] = feats["traffic_type"]
    out["pred_label"] = proba.idxmax(axis=1)
    out["threat_prob"] = model.threat_probability(proba)
    out["rule_score"] = rules["rule_score"]
    out["rule_hits"] = rules["rule_hits"]
    out["pps"] = feats["pps"]
    out["rate_anomaly"] = rate_anomaly(feats["pps"], feats["traffic_type"], cfg)
    out["risk"] = risk_score(out["threat_prob"], out["rule_score"], out["rate_anomaly"], cfg)
    out["band"] = risk_band(out["risk"], cfg)
    return out


def make_labeled_sets(cfg: dict, seed: int | None = None) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Deterministic (train, held-out test) labelled flow sets for the given config."""
    d = cfg["data"]
    seed = cfg["seed"] if seed is None else seed
    ev, an = d.get("evasive_attack_rate", 0.0), d.get("benign_anomaly_rate", 0.0)
    train = generate_labeled(d["train_flows"], seed, d["attack_share"], d["benign_mix"], ev, an)
    test = generate_labeled(d["test_flows"], seed + 1000, d["attack_share"], d["benign_mix"], ev, an)
    return train, test


def train_model(cfg: dict, seed: int | None = None) -> tuple[ThreatModel, pd.DataFrame]:
    """Train the threat model on synthetic labelled flows.  Returns (model, held-out test set)."""
    train, test = make_labeled_sets(cfg, seed)
    model = ThreatModel(cfg).fit(train)
    return model, test


def load_or_train_model(cfg: dict, path: str | Path | None = None, save: bool = True) -> ThreatModel:
    """Load the saved model if it exists and is compatible; otherwise train (and save) a new one."""
    p = resolve_path(path or cfg["model"]["path"])
    if p.exists():
        try:
            return ThreatModel.load(p, cfg)
        except Exception:
            pass
    model, _ = train_model(cfg)
    if save:
        model.save(p)
    return model
