# Review plan and where each deliverable lives

The git history is tagged `review-1`, `review-2`, `review-3`; checking out a tag shows the repository as it stood at that review.

| Review | Progress | Project stage | Deliverables | Code |
|---|---|---|---|---|
| **1** | ~25% | Design + Stage 1 (ingestion) + baseline rule classifier | Problem definition, architecture, flow schema, synthetic generator with attack campaigns, CSV ingestion, feature extraction, rule-based traffic-type classification and threat signatures | `generator.py`, `ingest.py`, `features.py`, `rules.py`, `presets.py`, `config/`, `docs/architecture.md` |
| **2** | ~65% | Stage 2 (ML detection), Stage 3 (risk), Stage 4 (steering), Stage 5 (endpoints) | RandomForest threat model, risk score with LOW / MEDIUM / HIGH bands, policy engine with overflow, four baselines, virtual IDS / Web / DNS endpoints with queues, offline simulator and metrics | `model.py`, `risk.py`, `pipeline.py`, `policy.py`, `engine.py`, `endpoints.py`, `simulator.py`, `scripts/train_model.py`, `scripts/run_simulation.py` |
| **3** | 100% | Stage 6 (dashboard) + evaluation | SQLite decision log, live replay, REST API, dashboard (live monitor, evaluation, flow analyzer), strategy comparison, load sweep, figures, Docker, CI, full documentation | `storage.py`, `live.py`, `api/`, `dashboard/`, `evaluation.py`, `plots.py`, `scripts/run_evaluation.py`, `scripts/serve.py`, `results/`, `Dockerfile`, `.github/` |

## Demo script for the final review

1. `make serve`, open the dashboard.
2. **Live monitor**: strategy *Round-robin*, speed 16x, Start. The slow DNS nodes saturate from the SYN-flood phase onward while the IDS nodes sit almost idle, and flows are dropped.
3. Reset, strategy *Policy engine*, Start. Same traffic, zero drops, HIGH-risk flows all on IDS nodes (see the "Risk mix per endpoint" chart and the decision log reasons).
4. **Evaluation**: comparison table, then the offered-load sweep.
5. **Flow analyzer**: pick *DNS tunnelling*, show the risk components and the steering decision; then *Normal web browsing*.
