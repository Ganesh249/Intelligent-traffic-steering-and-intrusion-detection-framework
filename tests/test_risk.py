import pandas as pd
import pytest

from tsids.risk import rate_anomaly, risk_band, risk_score


def test_weights_sum_to_one(cfg):
    assert sum(cfg["risk"]["weights"].values()) == pytest.approx(1.0)


def test_risk_extremes(cfg):
    assert risk_score(0.0, 0.0, 0.0, cfg) == 0.0
    assert risk_score(1.0, 1.0, 1.0, cfg) == pytest.approx(100.0)


def test_risk_is_monotonic_in_each_term(cfg):
    base = risk_score(0.3, 0.3, 0.3, cfg)
    assert risk_score(0.4, 0.3, 0.3, cfg) > base
    assert risk_score(0.3, 0.4, 0.3, cfg) > base
    assert risk_score(0.3, 0.3, 0.4, cfg) > base


def test_bands_use_config_thresholds(cfg):
    b = cfg["risk"]["bands"]
    s = pd.Series([0.0, b["low_max"] - 0.01, b["low_max"], b["medium_max"] - 0.01, b["medium_max"], 100.0])
    assert list(risk_band(s, cfg)) == ["LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH"]


def test_rate_anomaly_bounds_and_baseline(cfg):
    base = cfg["risk"]["baseline_pps"]["web"]
    ra = rate_anomaly(pd.Series([0.0, base, base * 1000.0]), pd.Series(["web"] * 3), cfg)
    assert ra.iloc[0] == 0.0 and ra.iloc[1] == 0.0 and ra.iloc[2] == 1.0


def test_scored_scenario_separates_benign_from_attacks(scored):
    benign = scored[scored["label"] == "benign"]["risk"].mean()
    attack = scored[scored["label"] != "benign"]["risk"].mean()
    assert benign < 15 and attack > 60
    assert scored["risk"].between(0, 100).all()
