import numpy as np
import pytest

from tsids.simulator import aggregate, compute_metrics, detection_summary, jain_index, run_strategy


def test_jain_index_extremes():
    assert jain_index([1, 1, 1, 1]) == pytest.approx(1.0)
    assert jain_index([1, 0, 0, 0]) == pytest.approx(0.25)
    assert jain_index([0, 0]) == 1.0


def test_run_is_deterministic(cfg, scored):
    a = run_strategy(scored, "policy", cfg).metrics
    b = run_strategy(scored, "policy", cfg).metrics
    assert a == b


def test_every_flow_gets_exactly_one_decision(cfg, scored):
    res = run_strategy(scored, "round_robin", cfg)
    assert len(res.decisions) == len(scored)
    assert res.decisions["flow_id"].is_unique
    assert sum(e["processed"] + e["dropped"] for e in res.endpoints) == len(scored)


def test_timeline_has_one_bucket_per_interval(cfg, scored):
    res = run_strategy(scored, "policy", cfg)
    assert len(res.timeline) == int(cfg["data"]["scenario_seconds"] / cfg["simulation"]["bucket_seconds"])
    assert all(0 <= v <= 1 for b in res.timeline for v in b["occ"].values())


def test_single_node_collapses_under_the_attack_mix(cfg, scored):
    m = run_strategy(scored, "single_node", cfg).metrics
    assert m["drop_rate_pct"] > 20 and m["jain_index"] < 0.3


def test_policy_beats_naive_baselines_on_drops_and_inspection(cfg, scored):
    pol = run_strategy(scored, "policy", cfg).metrics
    for base in ("single_node", "type_static", "round_robin"):
        b = run_strategy(scored, base, cfg).metrics
        assert pol["drop_rate_pct"] <= b["drop_rate_pct"], base
        assert pol["high_risk_inspected_pct"] > b["high_risk_inspected_pct"], base
        assert pol["p95_latency_ms"] < b["p95_latency_ms"], base


def test_policy_sends_all_high_risk_to_ids_at_nominal_load(cfg, scored):
    m = run_strategy(scored, "policy", cfg).metrics
    assert m["high_risk_inspected_pct"] == pytest.approx(100.0)


def test_metrics_internal_consistency(cfg, scored):
    res = run_strategy(scored, "least_loaded", cfg)
    m = res.metrics
    assert m["flows"] == len(scored)
    assert m["dropped"] == int(res.decisions["dropped"].sum())
    assert 0 <= m["jain_index"] <= 1 and 0 <= m["mean_util_pct"] <= 100


def test_detection_summary_orders_detectors(scored):
    d = detection_summary(scored)
    assert d["hybrid_risk"]["recall"] >= d["rules_only"]["recall"]
    assert d["ml_only"]["f1"] > d["rules_only"]["f1"]
    for v in d.values():
        assert v["tp"] + v["fp"] + v["fn"] + v["tn"] == len(scored)


def test_aggregate_mean_std():
    out = aggregate([{"a": 1.0}, {"a": 3.0}])
    assert out["a"]["mean"] == 2.0 and out["a"]["std"] == pytest.approx(1.0)


def test_compute_metrics_handles_all_dropped(cfg):
    import pandas as pd
    dec = pd.DataFrame([{"dropped": True, "latency": None, "label": "syn_flood", "band": "HIGH",
                         "endpoint_kind": "ids"}])
    m = compute_metrics(dec, [], [{"id": "a", "mean_util": 1.0}], cfg)
    assert m["drop_rate_pct"] == 100.0 and m["mean_latency_ms"] == 0.0 and np.isfinite(m["jain_index"])
