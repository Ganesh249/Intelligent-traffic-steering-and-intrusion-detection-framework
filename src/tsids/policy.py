"""Stage 4 - traffic-steering strategies.

``PolicyEngine`` is the proposed policy-driven, risk- and load-aware strategy.  The
other four are the baselines it is compared against:

=============  ===============================================================
single_node    every flow goes to one monitoring node (classic port mirror)
type_static    fixed type -> node map (web -> web-1, dns -> dns-1, other -> ids-1)
round_robin    cycle over all nodes, ignoring type, risk and load
least_loaded   always the globally least-loaded node, ignoring type and risk
policy         type + risk + load aware, with overflow (this project)
=============  ===============================================================

Every ``select`` returns ``(endpoint, reason)``; the reason is stored in the decision log
and shown on the dashboard so that each steering decision is explainable.
"""
from __future__ import annotations

from itertools import count

STRATEGIES = ["single_node", "type_static", "round_robin", "least_loaded", "policy"]

STRATEGY_LABELS = {
    "single_node": "Single monitoring node",
    "type_static": "Static type mapping",
    "round_robin": "Round-robin",
    "least_loaded": "Least-loaded (load only)",
    "policy": "Policy engine (proposed)",
}


class SingleNode:
    name = "single_node"

    def select(self, flow, endpoints, t):
        ep = next(e for e in endpoints if e.kind == "ids")
        return ep, "single monitoring node"


class TypeStatic:
    name = "type_static"

    def select(self, flow, endpoints, t):
        kind = flow["traffic_type"] if flow["traffic_type"] in ("web", "dns") else "ids"
        ep = next(e for e in endpoints if e.kind == kind)
        return ep, f"static map: {flow['traffic_type']} -> {ep.id}"


class RoundRobin:
    name = "round_robin"

    def __init__(self):
        self._i = count()

    def select(self, flow, endpoints, t):
        ep = endpoints[next(self._i) % len(endpoints)]
        return ep, "round-robin"


class LeastLoaded:
    name = "least_loaded"

    def select(self, flow, endpoints, t):
        ep = min(endpoints, key=lambda e: e.load(t))
        return ep, f"least-loaded node ({ep.load(t):.0%})"


class PolicyEngine:
    """Risk- and load-aware steering.

    1. *Eligible pool* from the security priority (risk band) and traffic type:
         HIGH   -> IDS nodes only (full deep inspection)
         MEDIUM -> nodes specialised for the traffic type, plus the IDS nodes
         LOW    -> nodes specialised for the traffic type
    2. Within the pool, nodes below the overload threshold are candidates; non-HIGH flows
       treat IDS nodes as full already at ``ids_reserve_threshold`` so headroom stays free
       for HIGH-risk traffic.  The candidate with the lowest (load + mismatch penalty) wins.
    3. If the whole pool is saturated: HIGH flows stay on the least-loaded IDS node, other
       flows overflow to spare capacity on other node types.
    """

    name = "policy"

    def __init__(self, cfg: dict):
        p = cfg["policy"]
        self.overload = float(p["overload_threshold"])
        self.ids_reserve = float(p["ids_reserve_threshold"])
        self.penalty = float(p["mismatch_penalty"])

    @staticmethod
    def _matched(ep, ttype) -> bool:
        return ep.kind == ttype or (ttype == "other" and ep.kind == "ids")

    def select(self, flow, endpoints, t):
        band, ttype = flow["band"], flow["traffic_type"]
        load = {e.id: e.load(t) for e in endpoints}
        ids = [e for e in endpoints if e.kind == "ids"]
        specialised = [e for e in endpoints if self._matched(e, ttype)]

        if band == "HIGH":
            pool, why = ids, "HIGH risk -> IDS pool"
        elif band == "MEDIUM":
            pool = specialised + [e for e in ids if e not in specialised]
            why = f"MEDIUM risk -> {ttype} + IDS pool"
        else:
            pool, why = specialised, f"LOW risk -> {ttype} pool"

        def limit(e):
            return self.overload if (band == "HIGH" or e.kind != "ids") else self.ids_reserve

        open_nodes = [e for e in pool if load[e.id] < limit(e)]
        if open_nodes:
            ep = min(open_nodes, key=lambda e: load[e.id] + (0 if self._matched(e, ttype) else self.penalty))
            return ep, f"{why}; least-loaded {ep.id} ({load[ep.id]:.0%})"

        # ---- whole pool saturated -> overflow
        if band == "HIGH":
            ep = min(ids, key=lambda e: load[e.id])
            return ep, f"HIGH risk; IDS pool saturated, least-loaded {ep.id} ({load[ep.id]:.0%})"

        outside = [e for e in endpoints if e not in pool and e.kind != "ids" and load[e.id] < self.overload]
        if outside:
            ep = min(outside, key=lambda e: load[e.id] + (0 if self._matched(e, ttype) else self.penalty))
            return ep, f"overflow: {ttype} pool saturated -> {ep.id} ({load[ep.id]:.0%})"

        ep = min(pool, key=lambda e: load[e.id])
        return ep, f"all nodes busy; least-loaded in pool {ep.id} ({load[ep.id]:.0%})"


def make_policy(strategy: str, cfg: dict):
    if strategy == "single_node":
        return SingleNode()
    if strategy == "type_static":
        return TypeStatic()
    if strategy == "round_robin":
        return RoundRobin()
    if strategy == "least_loaded":
        return LeastLoaded()
    if strategy == "policy":
        return PolicyEngine(cfg)
    raise ValueError(f"unknown strategy {strategy!r}; choose from {STRATEGIES}")
