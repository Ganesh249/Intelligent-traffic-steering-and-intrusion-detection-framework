# Methodology

## 1. Flow features (Stage 1)

Each flow record has 12 raw features:

| Feature | Meaning |
|---|---|
| `protocol`, `dst_port` | transport protocol and destination port |
| `duration` | flow duration in seconds |
| `fwd_pkts`, `bwd_pkts`, `fwd_bytes`, `bwd_bytes` | volume in each direction |
| `syn_ratio` | share of forward packets that are bare SYNs |
| `dns_qname_len` | DNS query-name length (0 for non-DNS) |
| `failed_ratio` | share of failed attempts (resets, auth failures, 4xx) |
| `src_flow_count` | flows from the same source in a recent window |
| `distinct_ports` | distinct destination ports the source touched in that window |

`features.add_derived` adds `total_pkts`, `total_bytes`, `pps`, `bps` (duration floored at 50 ms), `avg_pkt_size`, `resp_ratio` and protocol/port flags. The ML model uses 22 features in total.

## 2. Traffic classification and detection (Stage 2)

**Traffic type (rules).** `dns` if port 53; `web` if TCP to 80/443/8080/8443; otherwise `other`.

**Rule signatures (`rules.py`).** Ten threshold rules, each with a confidence weight `w`, for example:

| Rule | Condition | w |
|---|---|---|
| `syn_flood_rate` | `syn_ratio ≥ 0.8` and `pps ≥ 150` | 0.85 |
| `port_scan_wide` | `distinct_ports ≥ 40` and `total_pkts ≤ 6` | 0.90 |
| `dns_tunnel_long_name` | DNS and `qname_len ≥ 75` | 0.80 |
| `web_bruteforce` | web, `failed_ratio ≥ 0.45`, `src_flow_count ≥ 30` | 0.80 |
| `admin_bruteforce` | port 22/3389, `failed_ratio ≥ 0.5`, `src_flow_count ≥ 30` | 0.85 |

Matching rules combine by noisy-OR: `rule_score = 1 - Π(1 - w_i)`, so independent evidence accumulates but stays in [0, 1].

**ML model.** RandomForest (150 trees, depth 16, balanced class weights) predicts one of 7 classes. `P(threat) = 1 - P(benign)`.

## 3. Risk assessment (Stage 3)

```
rate_anomaly = clip( log10((pps+1) / (baseline_pps[type]+1)) / 2 , 0, 1)
risk         = 100 · (0.60·P(threat) + 0.25·rule_score + 0.15·rate_anomaly)
band         = LOW (< 35) | MEDIUM (35 to 70) | HIGH (≥ 70)
```

The weights favour the ML probability, with rules and rate acting as corroborating evidence. All values are in `config/default.yaml`.

## 4. Policy engine (Stage 4)

Per flow, using the band, the traffic type and the live queue occupancy of each endpoint:

1. **Pool.** HIGH: IDS nodes only. MEDIUM: nodes specialised for the type plus IDS nodes. LOW: specialised nodes only (`other` traffic is specialised for IDS nodes).
2. **Load limit.** A node is a candidate while occupancy is below 80%. For non-HIGH flows, IDS nodes count as full already at 60%, which keeps headroom for HIGH-risk traffic.
3. **Choice.** Lowest `occupancy + 0.25·[node not specialised for this type]`.
4. **Saturation.** If no node is a candidate: HIGH flows stay on the least-loaded IDS node (they are never diverted away from deep inspection); other flows overflow to spare capacity on a different node type, else the least-loaded node in the pool.

### Baselines

| Strategy | Rule |
|---|---|
| `single_node` | everything to `ids-1` (classic port mirror) |
| `type_static` | web → `web-1`, dns → `dns-1`, other → `ids-1` |
| `round_robin` | cycle over all six nodes |
| `least_loaded` | globally least-loaded node, ignoring type and risk |

## 5. Endpoint model (Stage 5)

Each endpoint is a single-server FIFO queue with a finite buffer (60 flows). The service time of a flow is `cost / rate`, with

```
cost = (1 + 0.5 · risk/100) · cost_matrix[endpoint kind][traffic type]
```

so riskier flows need deeper analysis, and a node not specialised for the traffic type is slower (for example a DNS node analysing web traffic costs 1.8×). If the buffer is full the flow is **dropped** (never analysed). Load is queue occupancy in [0, 1].

## 6. Metrics (Stage 6)

| Metric | Definition |
|---|---|
| Dropped flows % | flows rejected by a full buffer |
| Attack flows dropped % | same, restricted to ground-truth attacks |
| HIGH-risk inspected % | HIGH-risk flows that reached an IDS node and were not dropped |
| Mean / p95 latency | queue wait + service time of admitted flows |
| Time overloaded % | share of (bucket, node) pairs with occupancy ≥ 80% |
| Jain index | `(Σu)² / (n·Σu²)` over mean node utilisation; 1 = even, 1/n = one node does everything |
| Detection precision / recall / F1 / FPR | attack vs benign, for rules only (`rule_score ≥ 0.5`), ML only, and hybrid (band ≠ LOW) |

## 7. Synthetic data and its limits

Flows come from parametric generators per class (`generator.py`). To avoid a trivially separable problem the generator injects:

* hard negatives: bulk downloads, probe/health-check flows, long DNS names, long SSH sessions, busy NAT clients, mistyped logins;
* "low-and-slow" variants of every attack;
* `evasive_attack_rate` (5%) of attack flows that look exactly like benign traffic of the same type, and `benign_anomaly_rate` (2%) of benign flows that look like attacks.

**Consequence:** detection numbers measure this framework on *this* generator. The 5% / 2% overlap puts a ceiling of roughly 95% recall and 98% specificity on any detector. They are not a claim about accuracy on real networks. For that, map a public flow dataset (CIC-IDS2017, UNSW-NB15) to the 12 features, load it with `ingest.load_flows_csv`, and retrain.

The endpoint capacities, buffer sizes and cost matrix are modelling assumptions chosen so that the scenario stresses a single node but not a pool of six. The load sweep (0.5× to 3×) shows behaviour away from that operating point.
