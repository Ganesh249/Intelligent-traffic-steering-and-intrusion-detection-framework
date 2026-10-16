from tsids.storage import Database


def _row(i, band="HIGH", endpoint="ids-1", label="syn_flood", dropped=False):
    return {"flow_id": i, "ts": float(i), "traffic_type": "web", "label": label, "pred_label": label,
            "threat_prob": 0.9, "rule_score": 0.8, "rule_hits": "x", "rate_anomaly": 0.1, "risk": 80.0,
            "band": band, "endpoint": endpoint, "endpoint_kind": "ids", "reason": "r", "load_before": 0.1,
            "queue_before": 1, "dropped": dropped, "latency": None if dropped else 0.05}


def test_runs_and_decisions_roundtrip():
    db = Database(":memory:")
    rid = db.new_run("policy", 1, "live")
    db.insert_decisions(rid, [_row(i) for i in range(5)] + [_row(9, band="LOW", endpoint="web-1", label="benign")])
    db.finish_run(rid, "finished", {"drop_rate_pct": 0.0})
    assert db.count_decisions(rid) == 6
    run = db.runs()[0]
    assert run["status"] == "finished" and run["metrics"] == {"drop_rate_pct": 0.0}
    assert len(db.decisions(rid, limit=3)) == 3
    assert {d["band"] for d in db.decisions(rid, band="LOW")} == {"LOW"}
    assert len(db.decisions(rid, endpoint="web-1")) == 1
    assert all(d["label"] != "benign" for d in db.decisions(rid, attacks_only=True))


def test_decisions_default_to_latest_run_and_handle_empty_db():
    db = Database(":memory:")
    assert db.decisions() == []
    a, b = db.new_run("policy", 1), db.new_run("round_robin", 1)
    db.insert_decisions(a, [_row(1)])
    db.insert_decisions(b, [_row(2), _row(3)])
    assert len(db.decisions()) == 2


def test_dropped_flag_and_samples():
    db = Database(":memory:")
    rid = db.new_run("policy", 1)
    db.insert_decisions(rid, [_row(1, dropped=True)])
    assert db.decisions(rid)[0]["dropped"] == 1 and db.decisions(rid)[0]["latency"] is None
    db.insert_samples(rid, [{"t": 2.0, "occ": {"a": 0.1, "b": 0.2}, "busy": {"a": 0.5, "b": 0.6}}])
    n = db._conn.execute("SELECT COUNT(*) FROM samples WHERE run_id=?", (rid,)).fetchone()[0]
    assert n == 2
