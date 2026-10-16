# Policy-Based Intelligent Traffic Steering and Intrusion Detection

A working simulation framework for secure network monitoring. Network flows are **classified**, checked by **rules and a machine-learning model**, given a **risk score**, and then **steered by a policy engine** to a virtual IDS, Web or DNS analysis endpoint according to traffic type, risk and the endpoint's current load. A dashboard shows classes, threats, risk levels, endpoint utilisation and every steering decision.

![Live monitor](docs/images/dashboard_live.png)

## Results at a glance

Five steering strategies replayed on identical traffic (3 seeded scenarios, about 20,000 flows each, six attack campaigns plus a web flash crowd). Mean values; full tables in `results/metrics.json`.

| Strategy | Dropped flows | Attack flows dropped | HIGH-risk flows sent to IDS | Mean latency | p95 latency | Load balance (Jain) |
|---|---:|---:|---:|---:|---:|---:|
| Single monitoring node | 59.0% | 65.0% | 35.2% | 852 ms | 963 ms | 0.17 |
| Static type mapping | 28.8% | 45.4% | 22.5% | 417 ms | 1,861 ms | 0.47 |
| Round-robin | 7.1% | 8.5% | 33.6% | 551 ms | 2,859 ms | 0.89 |
| Least-loaded (load only) | 0.0% | 0.0% | 54.7% | **25 ms** | **55 ms** | **0.96** |
| **Policy engine (proposed)** | **0.0%** | **0.0%** | **100%** | 73 ms | 278 ms | 0.94 |

![Strategy comparison](results/figures/strategy_comparison.png)

**What the numbers say**

* The policy engine is the only strategy that guarantees every HIGH-risk flow reaches an IDS node, and it drops nothing at nominal load. A single node loses 59% of flows; static and round-robin mapping still lose 7 to 29%.
* **Honest trade-off:** plain least-loaded steering has *lower latency* at nominal load. It always picks the emptiest node, but it ignores risk, so only 55% of HIGH-risk flows get IDS inspection. The policy engine accepts some queueing on IDS nodes during attacks in return for the inspection guarantee.
* Under overload the picture shifts in the policy's favour. At 2× traffic it drops 15.4% of flows against 21.9% (least-loaded) and 27.3% (round-robin), still sends 73% of HIGH-risk flows to IDS (against 36% and 33%), and at 1.5× to 3× its p95 latency is lower than least-loaded's.

| Offered load | 0.5× | 1× | 1.5× | 2× | 3× |
|---|---:|---:|---:|---:|---:|
| Dropped, Policy | 0.0% | 0.0% | 3.6% | 15.4% | 34.7% |
| Dropped, Least-loaded | 0.0% | 0.0% | 6.0% | 21.9% | 45.2% |
| Dropped, Round-robin | 0.0% | 6.9% | 16.3% | 27.3% | 46.9% |
| HIGH to IDS, Policy | 100% | 100% | 92.3% | 73.2% | 49.1% |
| HIGH to IDS, Least-loaded | 70.7% | 54.6% | 46.4% | 35.9% | 23.4% |

![Load sweep](results/figures/load_sweep.png)

**Detection quality** (attack vs benign, traffic scenarios): rules only: precision 94.3%, recall 73.3%; ML only: 95.3% / 95.1%; hybrid risk level (MEDIUM or HIGH): 94.9% / 95.1%, false-alarm rate about 2%. Held-out 7-class accuracy 96.4%.

> **Read this before quoting the numbers.** All traffic is synthetic and the endpoints are a queueing model whose capacities and costs are assumptions in `config/default.yaml`. The generator deliberately makes 5% of attack flows look benign and 2% of benign flows look malicious, so about 95% recall is a ceiling set by the data, not a measured accuracy on real networks. The comparison between strategies is fair (same traffic, same cost model); the absolute values are not predictions. See [docs/methodology.md](docs/methodology.md) for how to retrain on a real flow dataset.

## Quick start

Requires Python 3.10+ (and Node only for the optional JS syntax check).

```bash
git clone <this repo> && cd traffic-steering-ids
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
make install            # or: pip install -r requirements-dev.txt
make train              # trains the ML threat model (about 5 s)
make serve              # dashboard at http://127.0.0.1:8000  (API docs at /docs)
```

Other commands:

| Command | What it does |
|---|---|
| `make test` | 74 tests + `node --check` on the dashboard script |
| `make eval` | full evaluation (about 40 s): writes `results/metrics.json` and `results/figures/*.png` |
| `python scripts/run_simulation.py --strategy policy --seed 11 --save-db` | one offline run, prints metrics, stores decisions in SQLite |
| `python scripts/generate_data.py --kind scenario --seed 11 --out data/scenario.csv` | export synthetic flows to CSV |
| `make docker-build docker-run` | run the dashboard in Docker (image not tested in the build environment) |

If the model file is missing, the server trains it automatically on first start.

## Using the dashboard

| Tab | What you can do |
|---|---|
| **Live monitor** | Pick a strategy, speed and scenario seed, press Start. Watch KPIs, per-endpoint queue load, risk mix over time, traffic classes, detected threat types and the decision log, each row showing the reason for the chosen endpoint. |
| **Evaluation** | Comparison table, bar charts, offered-load sweep, detector comparison, confusion matrix, risk by class, feature importance. "Run evaluation" regenerates everything. |
| **Flow analyzer** | Enter or pick an example flow; see traffic type, predicted class and probabilities, rules matched, the three risk components, and the policy's steering decision given the current load. |

<p>
<img src="docs/images/dashboard_evaluation.png" width="49%" alt="Evaluation tab">
<img src="docs/images/dashboard_analyzer.png" width="49%" alt="Flow analyzer tab">
</p>

## How it works

```mermaid
flowchart LR
    A["1 Ingestion<br/>flows"] --> B["2 Classify + detect<br/>rules + RandomForest"]
    B --> C["3 Risk score<br/>0-100, LOW/MED/HIGH"]
    C --> D{{"4 Policy engine<br/>type + risk + load"}}
    D --> E1["IDS nodes"]
    D --> E2["Web nodes"]
    D --> E3["DNS nodes"]
    E1 & E2 & E3 --> F["5 Deep analysis"]
    F -. load .-> D
    F --> G["6 SQLite + dashboard"]
```

```
risk = 100 · (0.60·P(threat from ML) + 0.25·rule_score + 0.15·rate_anomaly)
HIGH  -> IDS nodes only            MEDIUM -> matching nodes + IDS         LOW -> matching nodes
within the pool: lowest (load + mismatch penalty) below the 80% overload limit; overflow if saturated
```

Details: [architecture](docs/architecture.md) · [methodology](docs/methodology.md) · [REST API](docs/api.md) · [review plan](docs/reviews.md).

## Repository layout

```
├── config/default.yaml        every tunable: traffic, attacks, risk weights, endpoints, policy
├── src/tsids/
│   ├── generator.py ingest.py     Stage 1  synthetic flows, CSV ingestion
│   ├── features.py rules.py       Stage 2  features, traffic type, rule signatures
│   ├── model.py                   Stage 2  RandomForest threat model
│   ├── risk.py pipeline.py        Stage 3  risk score and bands, scoring pipeline
│   ├── policy.py engine.py        Stage 4  policy engine + 4 baselines, steering engine
│   ├── endpoints.py               Stage 5  virtual endpoints (queues, drops)
│   ├── simulator.py evaluation.py plots.py   offline runs, metrics, figures
│   ├── storage.py live.py api/    Stage 6  SQLite, live replay, FastAPI
│   └── presets.py config.py
├── dashboard/                 static UI (HTML/CSS/JS, Chart.js vendored, works offline)
├── scripts/                   train_model, run_simulation, run_evaluation, serve, ...
├── tests/                     74 tests (unit, integration, API)
├── results/                   metrics.json and figures from the last evaluation
├── docs/                      architecture, methodology, API, review plan, screenshots
├── Dockerfile  Makefile  pyproject.toml  .github/workflows/ci.yml
```

## Configuration

Edit `config/default.yaml` (or pass `--config`). Examples:

```yaml
risk:    {weights: {ml: 0.60, rule: 0.25, rate: 0.15}, bands: {low_max: 35, medium_max: 70}}
policy:  {overload_threshold: 0.80, ids_reserve_threshold: 0.60, mismatch_penalty: 0.25}
endpoints:
  - {id: ids-1, kind: ids, rate: 90, queue_limit: 60}     # add or remove nodes freely
```

Changing attack campaigns, flash crowds, traffic mix or endpoint capacities needs no code change.

## Using real traffic

Map a flow export (CICFlowMeter, Zeek, NetFlow) to the 12 columns in [docs/methodology.md](docs/methodology.md#1-flow-features-stage-1), load it with `tsids.ingest.load_flows_csv(path, column_map)`, train on a labelled export, and run `score_flows` followed by `simulator.run_strategy`. Features that the export lacks (for example `src_flow_count`, `distinct_ports`) have to be derived from per-source windows first.

## Known limitations

* Synthetic data and an assumed queueing model (see the note above); no live packet capture or real IDS engine (Snort/Suricata) behind the endpoints.
* Flow-level features only: no payload inspection.
* The policy thresholds and risk weights are hand-set, not optimised; a sweep or learning-based policy (e.g. reinforcement learning) is a natural extension.
* The live replay is single-session and in-process; it is meant for demonstration, not multi-user deployment.

## License

MIT, see [LICENSE](LICENSE). Chart.js (vendored in `dashboard/vendor/`) is MIT licensed, see its license file.
