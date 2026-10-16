import time

import pytest
from fastapi.testclient import TestClient

from tsids.api import create_app
from tsids.presets import PRESETS


@pytest.fixture()
def client(cfg, model, tmp_path):
    app = create_app(cfg=cfg, model=model, db_path=str(tmp_path / "t.db"), serve_dashboard=False)
    with TestClient(app) as c:
        yield c
        app.state.live.stop()


def wait_for(client, status, timeout=20.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        st = client.get("/api/state").json()
        if st["status"] == status:
            return st
        time.sleep(0.2)
    raise AssertionError(f"session never reached {status!r}: {client.get('/api/state').json()['status']}")


def test_health_and_config(client):
    h = client.get("/api/health").json()
    assert h["status"] == "ok" and "benign" in h["classes"]
    cfg = client.get("/api/config").json()
    assert [s["id"] for s in cfg["strategies"]][-1] == "policy" and len(cfg["endpoints"]) == 6


def test_analyze_every_preset(client):
    for p in PRESETS:
        r = client.post("/api/analyze", json=p["flow"])
        assert r.status_code == 200, p["name"]
        body = r.json()
        if p["expected"] == "benign":
            assert body["band"] == "LOW", p["name"]
        else:
            assert body["pred_label"] == p["expected"] and body["band"] == "HIGH", p["name"]
            assert body["steering"]["endpoint_kind"] == "ids"
        assert abs(sum(body["probabilities"].values()) - 1) < 1e-3


def test_analyze_validates_input(client):
    assert client.post("/api/analyze", json={"dst_port": 99999}).status_code == 422
    assert client.post("/api/analyze", json={"protocol": "ICMP"}).status_code == 422
    assert client.post("/api/analyze", json={"syn_ratio": 1.5}).status_code == 422


def test_live_session_runs_to_completion_and_persists(client):
    assert client.get("/api/state").json()["status"] == "idle"
    r = client.post("/api/session/start", json={"strategy": "policy", "speed": 150, "seed": 5})
    assert r.status_code == 200
    st = wait_for(client, "finished")
    assert st["progress"] == 1.0 and st["totals"]["flows"] > 1000
    assert st["metrics"]["drop_rate_pct"] == 0.0
    assert sum(st["by_band"].values()) == st["totals"]["flows"]
    assert len(st["endpoints"]) == 6 and st["timeline"]
    run = client.get("/api/runs").json()[0]
    assert run["status"] == "finished" and run["strategy"] == "policy"
    rows = client.get(f"/api/decisions?run_id={run['id']}&limit=1000").json()
    assert len(rows) == 1000
    high = client.get("/api/decisions?band=HIGH&limit=20").json()
    assert high and all(d["band"] == "HIGH" and d["endpoint_kind"] == "ids" for d in high)


def test_stop_and_restart(client):
    client.post("/api/session/start", json={"strategy": "round_robin", "speed": 5})
    time.sleep(0.5)
    stopped = client.post("/api/session/stop").json()
    assert stopped["status"] == "stopped"
    client.post("/api/session/start", json={"strategy": "policy", "speed": 150})
    assert wait_for(client, "finished")["strategy"] == "policy"
    reset = client.post("/api/session/reset").json()
    assert reset["status"] == "idle" and reset["totals"]["flows"] == 0


def test_session_rejects_unknown_strategy(client):
    assert client.post("/api/session/start", json={"strategy": "magic"}).status_code == 422
    assert client.post("/api/session/start", json={"speed": -1}).status_code == 422


def test_decision_filters_validate(client):
    assert client.get("/api/decisions?band=PURPLE").status_code == 422
    assert client.get("/api/decisions").json() == []


def test_evaluation_endpoint_before_any_run(client, monkeypatch):
    monkeypatch.setattr("tsids.api.app.load_results", lambda: None)
    assert client.get("/api/evaluation").json() == {"available": False}
