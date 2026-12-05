<p align="center">
  <strong>AEGIS-Ω</strong> — Advanced Multi-Stage Hybrid Intrusion Detection System<br/>
  <em>The Final Shield</em>
</p>

<p align="center">
  <a href="https://github.com/0xk212/aegis-omega/actions"><img src="https://img.shields.io/github/actions/workflow/status/0xk212/aegis-omega/ci.yml?branch=main&style=for-the-badge&label=CI" alt="CI"/></a>
  <a href="https://github.com/0xk212/aegis-omega/blob/main/LICENSE"><img src="https://img.shields.io/github/license/0xk212/aegis-omega?style=for-the-badge" alt="License"/></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.10%2B-blue?style=for-the-badge&logo=python&logoColor=white" alt="Python"/></a>
  <img src="https://img.shields.io/badge/status-alpha-orange?style=for-the-badge" alt="Status"/>
  <img src="https://img.shields.io/badge/architecture-zero--trust-purple?style=for-the-badge" alt="Architecture"/>
</p>

---

## Overview

**AEGIS-Ω** is a production-oriented, multi-stage hybrid Intrusion Detection System that combines signature-based detection, supervised machine learning, deep learning, and unsupervised anomaly detection under a **Zero-Trust cascading architecture**.

| Stage | Engine | Purpose |
|-------|--------|---------|
| 1 | **Signature Engine** | Ultra-fast detection of known threats (Suricata-style rules) |
| 2 | **Supervised ML** | Random Forest behavioral classification |
| 3 | **Deep Learning** | CNN-LSTM for spatial + temporal attack patterns |
| 4 | **Anomaly Detection** | Isolation Forest for zero-day & unknown threats |

Traffic is assumed malicious until proven otherwise. High-confidence detections short-circuit the pipeline for maximum efficiency and minimal latency.

### Key Capabilities

- **Zeek log ingestion** — native parsing of `conn.log` and related telemetry
- **Kafka high-throughput consumer** — production stream ingestion (mock fallback included)
- **Automated response** — safe dry-run mode + live `iptables` blocking
- **Elasticsearch + Grafana** — observability stack ready out of the box
- **Extensible detector interface** — add new engines with minimal code

---

## Architecture

```
                    ┌─────────────────────────────────────────────────┐
                    │                  AEGIS-Ω Pipeline               │
 Network / Zeek ──► │  Signature → ML → CNN-LSTM → Anomaly Detection  │ ──► Alerts
 Kafka Streams  ──► │         (Zero-Trust Early Exit)                 │ ──► Firewall
                    └─────────────────────────────────────────────────┘
                                         │
                    ┌────────────────────┼────────────────────┐
                    ▼                    ▼                    ▼
             Elasticsearch          Local JSONL          Grafana
```

---

## Quick Start

### Requirements

- Python **3.10+**
- Optional: Kafka, Elasticsearch, CUDA-capable GPU

### Installation

```bash
git clone https://github.com/0xk212/aegis-omega.git
cd aegis-omega

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

pip install -e ".[full,dev]"
```

### Train Models

```bash
python scripts/train_models.py
```

Generates realistic CICIDS2017 / UNSW-NB15 style data and trains:

- Random Forest classifier
- Isolation Forest anomaly detector
- CNN-LSTM deep model

### Run the Full System

```bash
python scripts/run_full_system.py
```

### Pipeline Demo Only

```bash
python scripts/run_pipeline_demo.py
```

---

## Project Structure

```
aegis-omega/
├── config/
│   └── config.yaml                 # Central configuration
├── src/aegis_omega/
│   ├── core/                       # Pipeline + base detector classes
│   ├── collectors/                 # Zeek reader + Kafka consumer
│   ├── feature_extraction/         # Flow feature engineering
│   ├── detectors/
│   │   ├── signature/              # Rule engine
│   │   ├── ml/                     # Supervised ML
│   │   ├── deep_learning/          # CNN-LSTM
│   │   └── anomaly/                # Isolation Forest
│   ├── response/                   # Alerts + Firewall
│   ├── storage/                    # Elasticsearch adapter
│   └── utils/
├── scripts/                        # Training & runners
├── docs/                           # Grafana dashboard + notes
├── tests/
├── pyproject.toml
└── README.md
```

---

## Configuration

All runtime behavior is controlled via `config/config.yaml`:

- Detection stages and thresholds
- Early-stop / Zero-Trust settings
- Model paths
- Storage backend
- Response actions (`log`, `alert`, `block`)

---

## Monitoring

Import the Grafana dashboard:

```
docs/grafana_dashboard_aegis_omega.json
```

Point it at Elasticsearch indices `aegis-omega-*` for:

- Live threat overview
- Detections by pipeline stage
- Top malicious source IPs
- Processing latency
- Alert stream

---

## Development

```bash
pip install -e ".[dev]"

ruff check src/
black src/
mypy src/
pytest
```

---

## Roadmap

- [ ] Native CICIDS2017 / UNSW-NB15 data loaders
- [ ] Suricata EVE JSON integration
- [ ] Continual / online learning
- [ ] Adversarial robustness module
- [ ] SOAR & webhook response plugins
- [ ] Helm chart for Kubernetes

---

## Disclaimer

AEGIS-Ω is a **research and defensive security** project.  
It is **not** a turnkey enterprise IDS. Always validate detections in a controlled environment before enabling live blocking (`dry_run: false`).

---

## License

Released under the [MIT License](LICENSE).

---

<p align="center">
  Built by <a href="https://github.com/0xk212">0xk212</a>
</p>
