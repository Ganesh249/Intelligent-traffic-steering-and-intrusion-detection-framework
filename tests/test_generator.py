import numpy as np

from tsids.generator import ATTACK_TYPES, RAW_COLUMNS, generate_labeled, generate_scenario


def test_labeled_has_schema_and_all_classes():
    df = generate_labeled(3000, seed=1)
    assert set(RAW_COLUMNS) <= set(df.columns)
    assert set(df["label"]) == {"benign", *ATTACK_TYPES}
    assert abs((df["label"] != "benign").mean() - 0.40) < 0.01


def test_generation_is_deterministic():
    a = generate_labeled(1000, seed=7)
    b = generate_labeled(1000, seed=7)
    assert a.equals(b)
    assert not a.equals(generate_labeled(1000, seed=8))


def test_scenario_is_time_ordered_and_contains_campaigns(cfg):
    df = generate_scenario(cfg, 3)
    assert df["ts"].is_monotonic_increasing
    assert df["ts"].min() >= 0 and df["ts"].max() <= cfg["data"]["scenario_seconds"]
    assert {"port_scan", "syn_flood", "dns_tunnel", "dns_flood"} <= set(df["label"])
    # a campaign only produces flows inside its time window
    scan = df[df["label"] == "port_scan"]["ts"]
    assert scan.min() >= 5 and scan.max() <= 15


def test_flash_crowd_raises_web_arrivals(cfg):
    df = generate_scenario(cfg, 3)
    web = df[(df["label"] == "benign") & (df["dst_port"].isin([80, 443, 8080, 8443]))]
    during = ((web["ts"] >= 30) & (web["ts"] < 50)).sum() / 20
    before = (web["ts"] < 20).sum() / 20
    assert during > 1.5 * before


def test_features_are_physically_plausible():
    df = generate_labeled(4000, seed=2)
    assert (df["duration"] > 0).all()
    assert (df[["fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes"]] >= 0).all().all()
    assert df["syn_ratio"].between(0, 1).all() and df["failed_ratio"].between(0, 1).all()
    assert np.isfinite(df[RAW_COLUMNS[2:]].to_numpy(dtype=float)).all()
