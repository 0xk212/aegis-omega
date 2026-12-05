# Changelog

All notable changes to **AEGIS-Ω** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-05

### Added
- Multi-stage Zero-Trust detection pipeline (Signature → ML → CNN-LSTM → Anomaly)
- Signature rule engine with built-in high-confidence rules
- Random Forest supervised classifier with heuristic fallback
- CNN-LSTM deep learning detector (PyTorch)
- Isolation Forest anomaly detector with heuristic fallback
- Zeek `conn.log` parser (TSV + gzip support)
- Kafka consumer with high-speed mock mode
- Automated firewall responder (dry-run + live iptables)
- Elasticsearch storage adapter with local JSONL fallback
- Grafana dashboard definition
- Central configuration via YAML
- Training script generating CICIDS/UNSW-style synthetic data
- Full system demo and pipeline demo scripts
- Professional packaging (`pyproject.toml`), CI, and documentation

### Notes
- First public alpha release
- Models are trained on synthetic data by default; replace with real CICIDS2017 / UNSW-NB15 for production use
