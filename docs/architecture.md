# Architecture

The framework follows the six stages of the project methodology. Each stage is one module; a flow record moves left to right and every steering decision is logged.

```mermaid
flowchart LR
    A["Stage 1<br/>Traffic ingestion<br/><code>generator.py</code> · <code>ingest.py</code>"] --> B["Stage 2<br/>Classification &amp; detection<br/><code>features.py</code> · <code>rules.py</code> · <code>model.py</code>"]
    B --> C["Stage 3<br/>Risk assessment<br/><code>risk.py</code>"]
    C --> D{{"Stage 4<br/>Policy engine<br/><code>policy.py</code>"}}
    D --> E1["ids-1 / ids-2"]
    D --> E2["web-1 / web-2"]
    D --> E3["dns-1 / dns-2"]
    E1 & E2 & E3 --> F["Stage 5<br/>Deep analysis<br/><code>endpoints.py</code>"]
    F -. "queue load" .-> D
    F --> G[("SQLite<br/><code>storage.py</code>")]
    G --> H["Stage 6<br/>Dashboard<br/><code>api/</code> + <code>dashboard/</code>"]
```

## Module map

| Stage | Module | Responsibility |
|---|---|---|
| 1 Ingestion | `generator.py` | Synthetic labelled flows and time-stamped attack scenarios (6 attack types, flash crowd) |
| 1 Ingestion | `ingest.py` | Schema validation and CSV loading for real flow exports |
| 2 Classification | `features.py` | Derived features (pps, bps, ratios) and rule-based traffic type: `web` / `dns` / `other` |
| 2 Detection | `rules.py` | 10 transparent threshold signatures, combined by noisy-OR into `rule_score` |
| 2 Detection | `model.py` | RandomForest, 7 classes (benign + 6 attacks), `P(threat) = 1 - P(benign)` |
| 3 Risk | `risk.py` | `risk = 100·(0.60·P(threat) + 0.25·rule_score + 0.15·rate_anomaly)` and LOW / MEDIUM / HIGH bands |
| 2-3 glue | `pipeline.py` | `score_flows()`: raw flows to scored flows; model train / load |
| 4 Steering | `policy.py` | `PolicyEngine` plus four baselines (single node, static map, round-robin, least-loaded) |
| 4-5 Steering | `engine.py` | Applies a strategy to one flow, computes analysis cost, produces the decision record |
| 5 Analysis | `endpoints.py` | Virtual IDS / Web / DNS node: single-server FIFO queue with finite buffer and drops |
| offline run | `simulator.py` | Replays a scenario, builds utilisation timelines, computes all metrics |
| 6 Backend | `storage.py`, `live.py`, `api/app.py` | SQLite log, accelerated live replay on a worker thread, REST API |
| 6 Frontend | `dashboard/` | Static HTML/CSS/JS + vendored Chart.js, served by the API |
| evaluation | `evaluation.py`, `plots.py` | Strategy comparison, load sweep, detection quality, figures |

## Decision flow for one flow record

```mermaid
flowchart TD
    S([flow record]) --> T["traffic type from protocol + port"]
    T --> M["ML: P(threat)"] & R["rules: rule_score"] & Q["rate anomaly"]
    M & R & Q --> K["risk score 0-100"]
    K --> Bd{"band"}
    Bd -- HIGH --> P1["pool = IDS nodes"]
    Bd -- MEDIUM --> P2["pool = type-matched nodes + IDS nodes"]
    Bd -- LOW --> P3["pool = type-matched nodes"]
    P1 & P2 & P3 --> L{"any node in pool<br/>below load limit?"}
    L -- yes --> W["pick lowest load + mismatch penalty"]
    L -- no --> O{"band = HIGH?"}
    O -- yes --> H["stay on least-loaded IDS node"]
    O -- no --> V["overflow to spare node of another type"]
    W & H & V --> Z(["admit to endpoint queue, log decision"])
```

## Runtime view

```mermaid
sequenceDiagram
    participant UI as Dashboard
    participant API as FastAPI
    participant LS as LiveSession (thread)
    participant EN as SteeringEngine
    participant DB as SQLite
    UI->>API: POST /api/session/start {strategy, speed, seed}
    API->>LS: start()
    loop every 0.1 s
        LS->>EN: process(flow) for flows due in this tick
        EN-->>LS: decision (endpoint, reason, latency / dropped)
        LS->>DB: insert decisions + utilisation samples
    end
    loop every 0.6 s
        UI->>API: GET /api/state
        API-->>UI: KPIs, endpoint load, timeline, recent decisions
    end
```

## Design choices

* **Simulation, not packet capture.** Flows are records with 12 features. This keeps experiments reproducible (seeded) and lets baselines be compared on identical traffic. Real exports can be ingested through `ingest.py`.
* **Everything tunable lives in `config/default.yaml`**: traffic ports, attack campaigns, risk weights and bands, endpoint capacities, policy thresholds.
* **Explainable decisions.** Each decision stores the rules that fired, the three risk components, the load of the chosen node and a human-readable reason.
* **Baselines share the engine.** All five strategies go through the same `SteeringEngine` and cost model, so only the selection rule differs.
