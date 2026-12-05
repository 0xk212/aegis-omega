# AEGIS-Ω Architecture

## Design Principles

1. **Zero-Trust Cascading** — Every flow is treated as potentially malicious until cleared by the pipeline. High-confidence malicious results terminate processing early.
2. **Separation of Concerns** — Collectors, feature extraction, detection engines, response, and storage are independent modules behind clear interfaces.
3. **Extensibility** — New detectors implement `BaseDetector` and plug into the pipeline without modifying core logic.
4. **Fail-Safe Defaults** — Firewall actions default to dry-run. Storage falls back to local JSONL when Elasticsearch is unavailable.
5. **Observability First** — Structured results, timing metrics, and Grafana-ready indices from day one.

## Pipeline Flow

```
Raw Flow / Zeek Record / Kafka Message
        │
        ▼
 FeatureExtractor  ──────────────────────────────────────┐
        │                                                 │
        ▼                                                 │
┌───────────────────┐                                     │
│ Signature Engine  │── malicious + high conf ──► ALERT + BLOCK
└─────────┬─────────┘                                     │
          │ no match / low conf                           │
          ▼                                                 │
┌───────────────────┐                                     │
│ ML Classifier     │── malicious + high conf ──► ALERT + BLOCK
└─────────┬─────────┘                                     │
          │                                                 │
          ▼                                                 │
┌───────────────────┐                                     │
│ CNN-LSTM          │── malicious + high conf ──► ALERT + BLOCK
└─────────┬─────────┘                                     │
          │                                                 │
          ▼                                                 │
┌───────────────────┐                                     │
│ Anomaly Detector  │── anomaly ────────────────► ALERT + BLOCK
└───────────────────┘                                     │
        │                                                 │
        └──────────── benign ─────────────────────────────┘
                              │
                              ▼
                     Elasticsearch / JSONL
                              │
                              ▼
                           Grafana
```

## Module Responsibilities

| Module | Responsibility |
|--------|----------------|
| `collectors` | Ingest Zeek logs and Kafka streams into normalized flow dicts |
| `feature_extraction` | Map raw fields to the common feature schema used by all detectors |
| `detectors.*` | Independent scoring engines returning `DetectionResult` |
| `core.pipeline` | Orchestrate stages, early-exit, aggregation, statistics |
| `response` | Alerting and optional automated blocking |
| `storage` | Persist decisions for search and dashboards |

## Model Lifecycle

1. Train offline with `scripts/train_models.py` (or your own CICIDS/UNSW pipeline).
2. Artifacts land in `data/models/`.
3. Detectors load weights/rules at pipeline startup.
4. Hot-reload of models is a planned enhancement.

## Threat Levels

- `benign` — no action
- `suspicious` — log / alert
- `malicious` — alert + optional block
- `critical` — alert + preferred block
