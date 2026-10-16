import pytest

from tsids.endpoints import Endpoint
from tsids.engine import SteeringEngine
from tsids.policy import STRATEGIES, PolicyEngine, make_policy


def eps(cfg):
    return [Endpoint(bucket_s=2.0, **e) for e in cfg["endpoints"]]


def flow(band="LOW", ttype="web", risk=None, ts=0.0):
    risk = {"LOW": 5.0, "MEDIUM": 50.0, "HIGH": 90.0}[band] if risk is None else risk
    return {"flow_id": 1, "ts": ts, "traffic_type": ttype, "band": band, "risk": risk, "label": "x", "pred_label": "x"}


def fill(ep, n):
    """Put ``n`` long-running flows into an endpoint so its load becomes n / queue_limit."""
    for _ in range(n):
        ep.admit(0.0, 1e6)


def test_high_risk_always_goes_to_ids(cfg):
    pol = PolicyEngine(cfg)
    for ttype in ("web", "dns", "other"):
        ep, _ = pol.select(flow("HIGH", ttype), eps(cfg), 0.0)
        assert ep.kind == "ids"


def test_low_risk_goes_to_specialised_node(cfg):
    pol = PolicyEngine(cfg)
    assert pol.select(flow("LOW", "web"), eps(cfg), 0.0)[0].kind == "web"
    assert pol.select(flow("LOW", "dns"), eps(cfg), 0.0)[0].kind == "dns"
    assert pol.select(flow("LOW", "other"), eps(cfg), 0.0)[0].kind == "ids"


def test_medium_risk_may_use_ids_when_specialised_nodes_are_busier(cfg):
    pol = PolicyEngine(cfg)
    e = eps(cfg)
    for ep in e:
        if ep.kind == "web":
            fill(ep, 45)                                   # 75 % load: still below overload, but busy
    chosen, _ = pol.select(flow("MEDIUM", "web"), e, 0.0)
    assert chosen.kind == "ids"


def test_picks_least_loaded_within_pool(cfg):
    pol = PolicyEngine(cfg)
    e = eps(cfg)
    fill(next(x for x in e if x.id == "web-1"), 20)
    assert pol.select(flow("LOW", "web"), e, 0.0)[0].id == "web-2"


def test_overflow_when_specialised_pool_is_saturated(cfg):
    pol = PolicyEngine(cfg)
    e = eps(cfg)
    for ep in e:
        if ep.kind == "dns":
            fill(ep, 55)                                   # > 80 % -> overloaded
    chosen, reason = pol.select(flow("LOW", "dns"), e, 0.0)
    assert chosen.kind != "dns" and "overflow" in reason


def test_ids_headroom_is_reserved_for_high_risk(cfg):
    pol = PolicyEngine(cfg)
    e = eps(cfg)
    for ep in e:
        if ep.kind == "ids":
            fill(ep, 40)                                   # 67 % > ids_reserve_threshold (60 %)
    chosen, _ = pol.select(flow("MEDIUM", "other"), e, 0.0)
    assert chosen.kind != "ids"                            # MEDIUM/other is kept off the busy IDS nodes
    chosen_high, _ = pol.select(flow("HIGH", "other"), e, 0.0)
    assert chosen_high.kind == "ids"                       # ...but HIGH may still use them


def test_high_risk_stays_on_ids_even_when_pool_saturated(cfg):
    pol = PolicyEngine(cfg)
    e = eps(cfg)
    for ep in e:
        if ep.kind == "ids":
            fill(ep, 58)
    chosen, reason = pol.select(flow("HIGH", "web"), e, 0.0)
    assert chosen.kind == "ids" and "saturated" in reason


def test_baselines(cfg):
    e = eps(cfg)
    assert {make_policy("single_node", cfg).select(flow(), e, 0.0)[0].id for _ in range(5)} == {"ids-1"}
    ts = make_policy("type_static", cfg)
    assert ts.select(flow(ttype="web"), e, 0.0)[0].id == "web-1"
    assert ts.select(flow(ttype="dns"), e, 0.0)[0].id == "dns-1"
    assert ts.select(flow(ttype="other"), e, 0.0)[0].id == "ids-1"
    rr = make_policy("round_robin", cfg)
    assert [rr.select(flow(), e, 0.0)[0].id for _ in range(len(e) + 1)] == [x.id for x in e] + [e[0].id]
    fill(e[0], 10)
    assert make_policy("least_loaded", cfg).select(flow(), e, 0.0)[0].id != e[0].id


def test_unknown_strategy_rejected(cfg):
    with pytest.raises(ValueError):
        make_policy("nope", cfg)


@pytest.mark.parametrize("strategy", STRATEGIES)
def test_engine_decision_record_is_complete(cfg, strategy):
    d = SteeringEngine(cfg, strategy).process(flow("HIGH", "web"))
    for key in ("flow_id", "ts", "band", "risk", "endpoint", "endpoint_kind", "reason", "dropped", "latency"):
        assert key in d
    assert d["dropped"] is False and d["latency"] > 0


def test_cost_grows_with_risk_and_is_lower_on_specialised_node(cfg):
    eng = SteeringEngine(cfg, "policy")
    web = next(e for e in eng.endpoints if e.kind == "web")
    dns = next(e for e in eng.endpoints if e.kind == "dns")
    assert eng.cost(web, flow(risk=90)) > eng.cost(web, flow(risk=5))
    assert eng.cost(web, flow(ttype="web")) < eng.cost(dns, flow(ttype="web"))
