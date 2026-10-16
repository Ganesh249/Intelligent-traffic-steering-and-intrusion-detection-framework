import pandas as pd
import pytest

from tsids.features import add_derived, classify_traffic_type
from tsids.ingest import load_flows_csv, validate_flows
from tsids.presets import PRESETS
from tsids.rules import apply_rules


def _frame(**kw):
    base = {"protocol": "TCP", "dst_port": 443, "duration": 1.0, "fwd_pkts": 10, "bwd_pkts": 10,
            "fwd_bytes": 1000.0, "bwd_bytes": 1000.0, "syn_ratio": 0.1, "dns_qname_len": 0,
            "failed_ratio": 0.0, "src_flow_count": 1, "distinct_ports": 1}
    base.update(kw)
    return pd.DataFrame([base])


@pytest.mark.parametrize("proto,port,expected", [
    ("TCP", 443, "web"), ("TCP", 80, "web"), ("UDP", 53, "dns"), ("TCP", 53, "dns"),
    ("TCP", 22, "other"), ("UDP", 123, "other"), ("UDP", 443, "other"),
])
def test_traffic_type_rules(cfg, proto, port, expected):
    df = _frame(protocol=proto, dst_port=port)
    assert classify_traffic_type(df, cfg).iloc[0] == expected


def test_derived_features(cfg):
    f = add_derived(_frame(duration=2.0, fwd_pkts=30, bwd_pkts=10, fwd_bytes=3000.0, bwd_bytes=1000.0), cfg).iloc[0]
    assert f["total_pkts"] == 40 and f["total_bytes"] == 4000
    assert f["pps"] == pytest.approx(20.0) and f["bps"] == pytest.approx(2000.0)
    assert f["avg_pkt_size"] == pytest.approx(100.0)
    assert f["is_web"] == 1 and f["is_dns"] == 0


def test_tiny_duration_does_not_explode_rates(cfg):
    f = add_derived(_frame(duration=0.0, fwd_pkts=2, bwd_pkts=0), cfg).iloc[0]
    assert f["pps"] <= 2 / 0.05 + 1e-9


def test_rules_fire_on_matching_presets(cfg):
    expected_rule = {"syn_flood": "syn_flood_rate", "port_scan": "port_scan_wide", "dns_tunnel": "dns_tunnel_long_name",
                     "dns_flood": "dns_flood_volume", "web_attack": "web_bruteforce", "ssh_bruteforce": "admin_bruteforce"}
    for p in PRESETS:
        df = add_derived(pd.DataFrame([p["flow"]]), cfg)
        r = apply_rules(df).iloc[0]
        if p["name"] in expected_rule:
            assert expected_rule[p["name"]] in r["rule_hits"].split("|"), p["name"]
            assert r["rule_score"] >= 0.7
        else:
            assert r["rule_score"] == 0.0, p["name"]


def test_rule_scores_stay_in_unit_interval(cfg):
    from tsids.generator import generate_labeled
    r = apply_rules(add_derived(generate_labeled(3000, 4), cfg))
    assert r["rule_score"].between(0, 1).all()


def test_validate_flows_rejects_missing_columns():
    with pytest.raises(ValueError, match="missing required columns"):
        validate_flows(pd.DataFrame({"protocol": ["TCP"]}))


def test_csv_roundtrip(tmp_path):
    from tsids.generator import generate_labeled
    df = generate_labeled(200, 1)
    p = tmp_path / "f.csv"
    df.to_csv(p, index=False)
    back = load_flows_csv(p)
    assert len(back) == 200 and "ts" in back.columns
