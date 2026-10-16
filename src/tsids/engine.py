"""Steering engine: applies a strategy to scored flows, one at a time (Stages 4-5)."""
from __future__ import annotations

from .endpoints import Endpoint
from .policy import make_policy


class SteeringEngine:
    def __init__(self, cfg: dict, strategy: str = "policy"):
        self.cfg = cfg
        self.strategy = strategy
        self.bucket_s = float(cfg["simulation"]["bucket_seconds"])
        self.endpoints = [Endpoint(bucket_s=self.bucket_s, **e) for e in cfg["endpoints"]]
        self.policy = make_policy(strategy, cfg)
        self._cost = cfg["analysis"]["cost_matrix"]
        self._risk_factor = float(cfg["analysis"]["risk_cost_factor"])

    # ------------------------------------------------------------------ cost model
    def cost(self, ep: Endpoint, flow: dict) -> float:
        """Analysis cost of a flow on an endpoint: deeper analysis for riskier flows,
        slower on endpoints not specialised for the flow's traffic type."""
        return (1.0 + self._risk_factor * flow["risk"] / 100.0) * self._cost[ep.kind][flow["traffic_type"]]

    # ------------------------------------------------------------------ steering
    def process(self, flow: dict) -> dict:
        """Steer one scored flow (``flow`` needs ts, traffic_type, band, risk) and return the decision."""
        t = float(flow["ts"])
        ep, reason = self.policy.select(flow, self.endpoints, t)
        load_before = ep.load(t)
        queue_before = len(ep.inflight)
        result = ep.admit(t, self.cost(ep, flow))
        dropped = result is None
        return {
            "flow_id": int(flow.get("flow_id", -1)),
            "ts": t,
            "strategy": self.strategy,
            "traffic_type": flow["traffic_type"],
            "label": flow.get("label", "unknown"),
            "pred_label": flow.get("pred_label", ""),
            "threat_prob": float(flow.get("threat_prob", 0.0)),
            "rule_score": float(flow.get("rule_score", 0.0)),
            "rule_hits": flow.get("rule_hits", ""),
            "rate_anomaly": float(flow.get("rate_anomaly", 0.0)),
            "risk": float(flow["risk"]),
            "band": flow["band"],
            "endpoint": ep.id,
            "endpoint_kind": ep.kind,
            "reason": reason,
            "load_before": round(load_before, 4),
            "queue_before": queue_before,
            "dropped": dropped,
            "latency": None if dropped else result[1] - t,
        }

    # ------------------------------------------------------------------ state
    def snapshot(self, t: float) -> list[dict]:
        return [e.snapshot(t) for e in self.endpoints]

    def reset(self) -> None:
        for e in self.endpoints:
            e.reset()
        self.policy = make_policy(self.strategy, self.cfg)
