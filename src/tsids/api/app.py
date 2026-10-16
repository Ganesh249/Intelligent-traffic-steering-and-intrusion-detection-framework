"""FastAPI backend: REST API + static dashboard."""
from __future__ import annotations

from typing import Literal

import pandas as pd
from fastapi import FastAPI, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .. import __version__
from ..config import REPO_ROOT, load_config, resolve_path
from ..evaluation import load_results, run_evaluation
from ..ingest import validate_flows
from ..live import LiveSession
from ..pipeline import load_or_train_model, score_flows
from ..policy import STRATEGIES, STRATEGY_LABELS
from ..presets import PRESETS
from ..storage import Database

DASHBOARD_DIR = REPO_ROOT / "dashboard"


class FlowIn(BaseModel):
    protocol: Literal["TCP", "UDP", "tcp", "udp"] = "TCP"
    dst_port: int = Field(443, ge=0, le=65535)
    duration: float = Field(1.0, ge=0)
    fwd_pkts: int = Field(10, ge=0)
    bwd_pkts: int = Field(10, ge=0)
    fwd_bytes: float = Field(1000, ge=0)
    bwd_bytes: float = Field(1000, ge=0)
    syn_ratio: float = Field(0.1, ge=0, le=1)
    dns_qname_len: int = Field(0, ge=0)
    failed_ratio: float = Field(0.0, ge=0, le=1)
    src_flow_count: int = Field(1, ge=0)
    distinct_ports: int = Field(1, ge=0)


class StartIn(BaseModel):
    strategy: str = "policy"
    speed: float | None = Field(None, gt=0, le=200)
    seed: int | None = None


def create_app(config_path: str | None = None, cfg: dict | None = None, model=None,
               db_path: str | None = None, serve_dashboard: bool = True) -> FastAPI:
    cfg = cfg or load_config(config_path)
    model = model or load_or_train_model(cfg)
    db = Database(db_path or resolve_path(cfg["storage"]["db_path"]))
    live = LiveSession(cfg, model, db)

    app = FastAPI(title="Traffic Steering & IDS", version=__version__,
                  description="Policy-based intelligent traffic steering and intrusion detection simulation.")
    app.state.cfg, app.state.model, app.state.db, app.state.live = cfg, model, db, live

    # ------------------------------------------------------------------ meta
    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__, "classes": model.classes_, "strategies": STRATEGIES}

    @app.get("/api/config")
    def get_config():
        return {
            "strategies": [{"id": s, "label": STRATEGY_LABELS[s]} for s in STRATEGIES],
            "endpoints": cfg["endpoints"],
            "risk": cfg["risk"],
            "policy": cfg["policy"],
            "scenario_seconds": cfg["data"]["scenario_seconds"],
            "live_speed": cfg["simulation"]["live_speed"],
            "bucket_seconds": cfg["simulation"]["bucket_seconds"],
        }

    @app.get("/api/presets")
    def presets():
        return PRESETS

    # ------------------------------------------------------------------ flow analyzer
    @app.post("/api/analyze")
    def analyze(flow: FlowIn):
        row = flow.model_dump()
        row["protocol"] = row["protocol"].upper()
        df = validate_flows(pd.DataFrame([row]))
        scored = score_flows(df, model, cfg).iloc[0]
        proba = model.predict_proba(df).iloc[0].sort_values(ascending=False)
        rec = scored.to_dict()
        steering = live.preview_steering(rec)
        return {
            "traffic_type": rec["traffic_type"],
            "pred_label": rec["pred_label"],
            "probabilities": {k: round(float(v), 4) for k, v in proba.items()},
            "threat_prob": round(float(rec["threat_prob"]), 4),
            "rule_score": round(float(rec["rule_score"]), 4),
            "rule_hits": [h for h in str(rec["rule_hits"]).split("|") if h],
            "rate_anomaly": round(float(rec["rate_anomaly"]), 4),
            "pps": round(float(rec["pps"]), 1),
            "risk": round(float(rec["risk"]), 2),
            "band": rec["band"],
            "steering": steering,
        }

    # ------------------------------------------------------------------ live session
    @app.post("/api/session/start")
    def session_start(body: StartIn):
        if body.strategy not in STRATEGIES:
            raise HTTPException(422, f"unknown strategy {body.strategy!r}; choose from {STRATEGIES}")
        return live.start(body.strategy, body.speed, body.seed)

    @app.post("/api/session/stop")
    def session_stop():
        live.stop()
        return live.state(include_log=False)

    @app.post("/api/session/reset")
    def session_reset():
        live.reset()
        return live.state(include_log=False)

    @app.get("/api/state")
    def state():
        return live.state()

    # ------------------------------------------------------------------ stored decisions
    @app.get("/api/runs")
    def runs(limit: int = Query(20, ge=1, le=200)):
        return db.runs(limit)

    @app.get("/api/decisions")
    def decisions(run_id: int | None = None, limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                  band: str | None = None, endpoint: str | None = None, attacks_only: bool = False):
        if band and band.upper() not in ("LOW", "MEDIUM", "HIGH"):
            raise HTTPException(422, "band must be LOW, MEDIUM or HIGH")
        return db.decisions(run_id, limit, offset, band, endpoint, attacks_only)

    # ------------------------------------------------------------------ evaluation
    @app.get("/api/evaluation")
    def evaluation():
        res = load_results()
        if res is None:
            return JSONResponse({"available": False}, status_code=200)
        return {"available": True, **res}

    @app.post("/api/evaluation/run")
    async def evaluation_run():
        res = await run_in_threadpool(run_evaluation, cfg, model)
        return {"available": True, **res}

    # ------------------------------------------------------------------ dashboard
    if serve_dashboard and DASHBOARD_DIR.exists():
        app.mount("/", StaticFiles(directory=str(DASHBOARD_DIR), html=True), name="dashboard")

    return app

