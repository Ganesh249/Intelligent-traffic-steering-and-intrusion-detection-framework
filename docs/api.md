# REST API

Base URL `http://127.0.0.1:8000`. Interactive docs at `/docs` (OpenAPI).

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | status, version, model classes, strategy ids |
| GET | `/api/config` | strategies, endpoint definitions, risk and policy settings used by the UI |
| GET | `/api/presets` | example flows (benign and each attack type) |
| POST | `/api/analyze` | classify, score and steer a single flow |
| POST | `/api/session/start` | start a live replay `{strategy?, speed?, seed?}` |
| POST | `/api/session/stop` | stop the running replay |
| POST | `/api/session/reset` | stop and clear state |
| GET | `/api/state` | live snapshot: KPIs, endpoint load, timeline, latest decisions |
| GET | `/api/runs` | stored runs (`limit`) |
| GET | `/api/decisions` | stored decisions: `run_id`, `limit`, `offset`, `band`, `endpoint`, `attacks_only` |
| GET | `/api/evaluation` | results of the last evaluation (`{"available": false}` if none) |
| POST | `/api/evaluation/run` | run the full evaluation (30 to 60 s) and store it |

## Examples

```bash
# analyse one flow
curl -s localhost:8000/api/analyze -H 'content-type: application/json' -d '{
  "protocol": "TCP", "dst_port": 443, "duration": 0.9, "fwd_pkts": 320, "bwd_pkts": 3,
  "fwd_bytes": 19200, "bwd_bytes": 180, "syn_ratio": 0.96, "failed_ratio": 0.62,
  "src_flow_count": 6, "distinct_ports": 1 }'
```
```json
{"traffic_type": "web", "pred_label": "syn_flood", "risk": 85.9, "band": "HIGH",
 "rule_hits": ["syn_flood_rate"],
 "steering": {"endpoint": "ids-1", "endpoint_kind": "ids",
              "reason": "HIGH risk -> IDS pool; least-loaded ids-1 (0%)"}}
```

```bash
# replay a scenario with round-robin steering at 16x speed, then read the high-risk decisions
curl -s -X POST localhost:8000/api/session/start -H 'content-type: application/json' \
     -d '{"strategy": "round_robin", "speed": 16, "seed": 21}'
curl -s 'localhost:8000/api/decisions?band=HIGH&limit=5'
```

## Errors

Validation failures return HTTP 422 with a `detail` field (unknown strategy, out-of-range port, ratio above 1, unknown risk band).
