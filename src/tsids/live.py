"""Live replay session (Stage 6 backend).

Replays a pre-scored scenario through the steering engine in (accelerated) real time on a
worker thread, persists every decision to SQLite, and exposes a thread-safe ``state()``
snapshot that the dashboard polls.
"""
from __future__ import annotations

import threading
import time
from collections import Counter, deque

import pandas as pd

from .engine import SteeringEngine
from .generator import generate_scenario
from .pipeline import score_flows
from .policy import STRATEGIES, STRATEGY_LABELS, PolicyEngine
from .simulator import compute_metrics
from .storage import Database

TICK = 0.1            # real seconds between replay ticks
RECENT = 40           # decisions kept for the dashboard log
TIMELINE_KEEP = 90    # buckets kept for the live charts


class LiveSession:
    def __init__(self, cfg: dict, model, db: Database | None = None):
        self.cfg = cfg
        self.model = model
        self.db = db
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._scenario_cache: dict[int, pd.DataFrame] = {}
        self._init_state("policy", cfg["simulation"]["live_scenario_seed"], cfg["simulation"]["live_speed"])

    # ------------------------------------------------------------------ state
    def _init_state(self, strategy: str, seed: int, speed: float) -> None:
        self.strategy = strategy
        self.seed = seed
        self.speed = float(speed)
        self.engine = SteeringEngine(self.cfg, strategy)
        self.flows: list[dict] = []
        self.idx = 0
        self.clock = 0.0
        self.duration = float(self.cfg["data"]["scenario_seconds"])
        self.status = "idle"            # idle | running | finished | stopped
        self.run_id: int | None = None
        self.decisions: list[dict] = []
        self.recent: deque[dict] = deque(maxlen=RECENT)
        self.timeline: deque[dict] = deque(maxlen=TIMELINE_KEEP)
        self._next_bucket = 0
        self._band_in_bucket: Counter = Counter()
        self.final_metrics: dict | None = None
        self.c = Counter()
        self.by_type: Counter = Counter()
        self.by_label: Counter = Counter()
        self.by_band: Counter = Counter()
        self.by_endpoint_band: dict[str, Counter] = {}
        self.latency_sum = 0.0

    def scored_scenario(self, seed: int) -> pd.DataFrame:
        with self._lock:
            if seed not in self._scenario_cache:
                raw = generate_scenario(self.cfg, seed)
                self._scenario_cache[seed] = score_flows(raw, self.model, self.cfg)
            return self._scenario_cache[seed]

    # ------------------------------------------------------------------ control
    def start(self, strategy: str = "policy", speed: float | None = None, seed: int | None = None) -> dict:
        if strategy not in STRATEGIES:
            raise ValueError(f"unknown strategy {strategy!r}")
        self.stop()
        seed = self.cfg["simulation"]["live_scenario_seed"] if seed is None else int(seed)
        speed = self.cfg["simulation"]["live_speed"] if speed is None else float(speed)
        scored = self.scored_scenario(seed)
        with self._lock:
            self._init_state(strategy, seed, max(0.1, speed))
            self.flows = scored.to_dict("records")
            self.status = "running"
            if self.db:
                self.run_id = self.db.new_run(strategy, seed, "live")
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, name="live-session", daemon=True)
            self._thread.start()
        return self.state(include_log=False)

    def stop(self) -> None:
        thread = self._thread
        if thread and thread.is_alive():
            self._stop.set()
            thread.join(timeout=5)
        with self._lock:
            if self.status == "running":
                self.status = "stopped"
                if self.db and self.run_id:
                    self.db.finish_run(self.run_id, "stopped", self._current_metrics())

    def reset(self) -> None:
        self.stop()
        with self._lock:
            self._init_state(self.strategy, self.seed, self.speed)

    # ------------------------------------------------------------------ worker
    def _loop(self) -> None:
        while not self._stop.is_set():
            began = time.time()
            batch: list[dict] = []
            new_buckets: list[dict] = []
            with self._lock:
                self.clock = min(self.duration, self.clock + self.speed * TICK)
                while self.idx < len(self.flows) and self.flows[self.idx]["ts"] <= self.clock:
                    d = self.engine.process(self.flows[self.idx])
                    self.idx += 1
                    self._account(d)
                    batch.append(d)
                new_buckets = self._close_buckets(self.clock)
                finished = self.clock >= self.duration and self.idx >= len(self.flows)
                if finished:
                    new_buckets += self._close_buckets(self.duration + self.engine.bucket_s)
                    self.status = "finished"
                    self.final_metrics = self._current_metrics()
            if self.db and self.run_id:
                self.db.insert_decisions(self.run_id, batch)
                self.db.insert_samples(self.run_id, new_buckets)
                if finished:
                    self.db.finish_run(self.run_id, "finished", self.final_metrics)
            if finished:
                return
            self._stop.wait(max(0.0, TICK - (time.time() - began)))

    def _account(self, d: dict) -> None:
        self.decisions.append(d)
        self.recent.appendleft(_compact(d))
        self.c["flows"] += 1
        self.by_type[d["traffic_type"]] += 1
        self.by_band[d["band"]] += 1
        self._band_in_bucket[d["band"]] += 1
        if d["pred_label"] != "benign":
            self.by_label[d["pred_label"]] += 1
        self.by_endpoint_band.setdefault(d["endpoint"], Counter())[d["band"]] += 1
        if d["dropped"]:
            self.c["dropped"] += 1
        else:
            self.latency_sum += d["latency"]
        is_attack = d["label"] != "benign"
        flagged = d["band"] != "LOW"
        self.c["attacks"] += is_attack
        self.c["flagged_attacks"] += is_attack and flagged
        self.c["false_alarms"] += (not is_attack) and flagged
        self.c["high"] += d["band"] == "HIGH"

    def _close_buckets(self, upto: float) -> list[dict]:
        out = []
        bs = self.engine.bucket_s
        while (self._next_bucket + 1) * bs <= upto:
            end = (self._next_bucket + 1) * bs
            entry = {
                "t": end,
                "occ": {e.id: round(e.load(end), 4) for e in self.engine.endpoints},
                "busy": {e.id: round(e.busy_fraction(self._next_bucket), 4) for e in self.engine.endpoints},
                "bands": {b: self._band_in_bucket.get(b, 0) for b in ("LOW", "MEDIUM", "HIGH")},
            }
            self._band_in_bucket = Counter()
            self.timeline.append(entry)
            out.append(entry)
            self._next_bucket += 1
        return out

    def _current_metrics(self) -> dict | None:
        if not self.decisions:
            return None
        tl = list(self.timeline) or [{"occ": {e.id: 0.0 for e in self.engine.endpoints}}]
        summary = [{"id": e.id, "mean_util": min(1.0, e.service_time / max(self.clock, 1e-9))}
                   for e in self.engine.endpoints]
        return compute_metrics(pd.DataFrame(self.decisions), tl, summary, self.cfg)

    # ------------------------------------------------------------------ snapshot for the API
    def state(self, include_log: bool = True) -> dict:
        with self._lock:
            n = self.c["flows"]
            served = n - self.c["dropped"]
            attacks, flagged, alarms = self.c["attacks"], self.c["flagged_attacks"], self.c["false_alarms"]
            eps = self.engine.snapshot(self.clock)
            for e in eps:
                e["bands"] = dict(self.by_endpoint_band.get(e["id"], {}))
            return {
                "status": self.status,
                "strategy": self.strategy,
                "strategy_label": STRATEGY_LABELS[self.strategy],
                "run_id": self.run_id,
                "seed": self.seed,
                "speed": self.speed,
                "sim_time": round(self.clock, 2),
                "duration": self.duration,
                "progress": round(self.clock / self.duration, 4) if self.duration else 0.0,
                "totals": {
                    "flows": n,
                    "dropped": self.c["dropped"],
                    "drop_rate_pct": round(100.0 * self.c["dropped"] / n, 2) if n else 0.0,
                    "high_risk": self.c["high"],
                    "threats_flagged": self.by_band["MEDIUM"] + self.by_band["HIGH"],
                    "avg_latency_ms": round(1000.0 * self.latency_sum / served, 1) if served else 0.0,
                    "attacks_true": attacks,
                    "attacks_flagged": flagged,
                    "false_alarms": alarms,
                    "recall_pct": round(100.0 * flagged / attacks, 1) if attacks else None,
                    "precision_pct": round(100.0 * flagged / (flagged + alarms), 1) if flagged + alarms else None,
                },
                "by_type": {k: self.by_type.get(k, 0) for k in ("web", "dns", "other")},
                "by_band": {k: self.by_band.get(k, 0) for k in ("LOW", "MEDIUM", "HIGH")},
                "by_label": dict(self.by_label),
                "endpoints": eps,
                "timeline": list(self.timeline),
                "recent": list(self.recent) if include_log else [],
                "metrics": self.final_metrics,
            }

    # ------------------------------------------------------------------ dry-run steering for one flow
    def preview_steering(self, flow: dict) -> dict:
        """What would the *proposed policy* do with this scored flow, given the current endpoint load?"""
        with self._lock:
            policy = PolicyEngine(self.cfg)
            ep, reason = policy.select(flow, self.engine.endpoints, self.clock)
            return {"endpoint": ep.id, "endpoint_kind": ep.kind, "reason": reason,
                    "load": round(ep.load(self.clock), 4), "est_cost": round(self.engine.cost(ep, flow), 3)}


def _compact(d: dict) -> dict:
    return {
        "flow_id": d["flow_id"], "ts": round(d["ts"], 2), "traffic_type": d["traffic_type"],
        "label": d["label"], "pred_label": d["pred_label"], "risk": round(d["risk"], 1),
        "band": d["band"], "endpoint": d["endpoint"], "reason": d["reason"],
        "dropped": d["dropped"],
        "latency_ms": None if d["latency"] is None else round(d["latency"] * 1000, 1),
    }

