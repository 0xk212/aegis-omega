#!/usr/bin/env python3
"""
AEGIS-Ω Full System Runner
Integrates:
  - Zeek log reader
  - Kafka (mock / real)
  - Multi-stage detection pipeline (Signature + ML + CNN-LSTM + Anomaly)
  - Automated Firewall response
  - Elasticsearch / local storage
"""

import sys
from pathlib import Path
from typing import Dict, Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box

from aegis_omega.utils.logger import setup_logger
from aegis_omega.core.pipeline import AegisPipeline
from aegis_omega.detectors.signature.rule_engine import RuleBasedDetector
from aegis_omega.detectors.ml.ml_classifier import MLClassifierDetector
from aegis_omega.detectors.deep_learning.cnn_lstm import CNNLSTMDetector
from aegis_omega.detectors.anomaly.anomaly_detector import AnomalyDetector
from aegis_omega.feature_extraction.extractor import FeatureExtractor
from aegis_omega.collectors.zeek_reader import ZeekLogReader, create_sample_zeek_conn_log
from aegis_omega.collectors.kafka_consumer import KafkaIngestor
from aegis_omega.response.firewall import FirewallResponder
from aegis_omega.response.alert_manager import AlertManager
from aegis_omega.storage.elasticsearch_store import ElasticsearchStore

console = Console()


def build_pipeline() -> AegisPipeline:
    detectors = [
        RuleBasedDetector(config={"enabled": True}),
        MLClassifierDetector(config={
            "enabled": True,
            "threshold": 0.70,
            "model_path": str(ROOT / "data/models/ml_classifier.joblib"),
        }),
        CNNLSTMDetector(config={
            "enabled": True,
            "threshold": 0.72,
            "sequence_length": 8,
            "model_path": str(ROOT / "data/models/cnn_lstm.pt"),
            "device": "cpu",
        }),
        AnomalyDetector(config={
            "enabled": True,
            "threshold": 0.60,
            "contamination": 0.06,
            "model_path": str(ROOT / "data/models/anomaly_detector.joblib"),
        }),
    ]
    pipeline = AegisPipeline(
        detectors=detectors,
        early_stop_on_malicious=True,
        confidence_threshold=0.82,
    )
    pipeline.load_all()
    return pipeline


def main():
    setup_logger("INFO")

    console.print(Panel.fit(
        "[bold cyan]AEGIS-Ω[/bold cyan] — Full Hybrid IDS System\n"
        "[dim]Zeek + Kafka + Signature + ML + CNN-LSTM + Anomaly + Firewall + ES[/dim]",
        border_style="cyan",
    ))

    # --- Components ---
    extractor = FeatureExtractor()
    pipeline = build_pipeline()
    firewall = FirewallResponder(dry_run=True, block_duration_minutes=30)
    alerter = AlertManager(config={"enabled": True, "actions": ["log", "alert"]})
    store = ElasticsearchStore(
        hosts=["http://localhost:9200"],
        index_prefix="aegis-omega",
        use_local_fallback=True,
    )

    # --- 1. Zeek Log Demo ---
    console.print("\n[bold]▶ Phase 1: Zeek Log Ingestion[/bold]")
    sample_log = ROOT / "data/raw/zeek/conn.log"
    create_sample_zeek_conn_log(sample_log)

    zeek = ZeekLogReader(log_dir=ROOT / "data/raw/zeek")
    zeek_results = []

    for flow in zeek.read_conn_logs("conn.*"):
        features = extractor.extract(flow)
        decision = pipeline.process(features)
        alerter.handle(decision, flow)
        firewall.handle_decision(decision, flow)
        store.store_detection(decision, flow)
        zeek_results.append((flow, decision))

    # --- 2. Kafka Mock Stream ---
    console.print("\n[bold]▶ Phase 2: Kafka High-Speed Stream (Mock)[/bold]")
    kafka = KafkaIngestor(use_mock=True)
    kafka.start()

    kafka_count = 0
    for flow in kafka.consume():
        features = extractor.extract(flow)
        decision = pipeline.process(features)
        alerter.handle(decision, flow)
        firewall.handle_decision(decision, flow)
        store.store_detection(decision, flow)
        kafka_count += 1
        if kafka_count >= 12:
            break
    kafka.stop()

    # --- Summary Table ---
    console.print("\n")
    table = Table(
        title="AEGIS-Ω Detection Summary (Zeek + Kafka)",
        box=box.ROUNDED,
        show_lines=True,
        header_style="bold magenta",
    )
    table.add_column("Source", style="cyan")
    table.add_column("Decision", justify="center")
    table.add_column("Level")
    table.add_column("Confidence", justify="right")
    table.add_column("Stage", style="yellow")
    table.add_column("Blocked?", justify="center")

    for flow, decision in zeek_results:
        src = flow.get("src_ip", "?")
        dec = "[red]MALICIOUS[/red]" if decision["is_malicious"] else "[green]BENIGN[/green]"
        blocked = "YES" if firewall.should_block(decision) else "—"
        table.add_row(
            f"Zeek:{src}",
            dec,
            decision["threat_level"],
            f"{decision['confidence']:.1%}",
            decision.get("triggered_stage") or "—",
            blocked,
        )

    console.print(table)

    # Stats
    stats = pipeline.get_stats()
    blocked = firewall.get_blocked_ips()

    console.print("\n[bold]System Statistics[/bold]")
    console.print(f"  Flows processed     : {stats['total_processed']}")
    console.print(f"  Malicious detected  : {stats['malicious_detected']}")
    console.print(f"  Benign              : {stats['benign']}")
    console.print(f"  Stage early-stops   : {stats['stage_stops']}")
    console.print(f"  IPs blocked (dry)   : {len(blocked)}")
    if blocked:
        for ip, exp in list(blocked.items())[:5]:
            console.print(f"    • {ip} until {exp}")

    console.print(Panel.fit(
        "[bold green]AEGIS-Ω Full System run completed.[/bold green]\n\n"
        "Components active:\n"
        "  ✓ Zeek log reader\n"
        "  ✓ Kafka ingestion (mock)\n"
        "  ✓ Signature + ML + CNN-LSTM + Anomaly pipeline\n"
        "  ✓ Automated Firewall responder (dry-run)\n"
        "  ✓ Elasticsearch / local JSONL storage\n"
        "  ✓ Grafana dashboard definition ready\n\n"
        "Next: Place real CICIDS/UNSW CSVs or train with more data,\n"
        "connect real Kafka & Elasticsearch, set dry_run=False for live blocking.",
        border_style="green",
    ))


if __name__ == "__main__":
    main()
