import json

from tsids.evaluation import run_evaluation, run_load_sweep


def test_load_sweep_is_json_roundtrip_safe_and_aligned(cfg, model):
    sw = run_load_sweep(cfg, model, [0.5, 1.0, 2.0], [5], ["round_robin", "policy"])
    back = json.loads(json.dumps(sw))                      # float keys would not survive a JSON round trip
    assert back["multipliers"] == [0.5, 1.0, 2.0]
    for strat, points in back["strategies"].items():
        assert len(points) == 3, strat
        assert all("drop_rate_pct" in pt for pt in points)


def test_more_load_never_reduces_round_robin_drops(cfg, model):
    sw = run_load_sweep(cfg, model, [0.5, 2.0, 3.0], [5], ["round_robin"])
    drops = [pt["drop_rate_pct"]["mean"] for pt in sw["strategies"]["round_robin"]]
    assert drops == sorted(drops)


def test_run_evaluation_structure(cfg, model):
    res = run_evaluation(cfg, model, seeds=[5], strategies=["round_robin", "policy"], write=False, sweep=False)
    assert set(res["strategies"]) == {"round_robin", "policy"}
    det = res["detection"]
    assert {"model_test", "scenario", "risk_by_label", "feature_importance"} <= set(det)
    tl = res["strategies"]["policy"]["timeline"]
    assert len(tl["t"]) == len(next(iter(tl["occ"].values())))
    json.dumps(res)                                         # whole result must be serialisable
