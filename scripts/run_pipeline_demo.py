#!/usr/bin/env python3
"""
AEGIS-Ω Pipeline Demo
Demonstrates the multi-stage hybrid detection pipeline with synthetic traffic.
"""

import sys
from pathlib import Path

# Add src to path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

from aegis_omega.utils.logger import setup_logger
from aegis_omega.core.pipeline import AegisPipeline
from aegis_omega.detectors.signature.rule_engine import RuleBasedDetector
from aegis_omega.detectors.ml.ml_classifier import MLClassifierDetector
from aegis_omega.detectors.anomaly.anomaly_detector import AnomalyDetector
from aegis_omega.feature_extraction.extractor import FeatureExtractor


console = Console()


def create_sample_flows():
    """Generate realistic synthetic network flows for demonstration."""
    return [
        # 1. Normal HTTPS browsing
        {
            "name": "Normal HTTPS",
            "duration": 4.2,
            "total_fwd_packets": 28,
            "total_bwd_packets": 35,
            "total_length_fwd_packets": 3200,
            "total_length_bwd_packets": 18500,
            "fwd_packet_length_mean": 114.3,
            "bwd_packet_length_mean": 528.6,
            "packet_length_mean": 340.0,
            "packet_length_std": 210.5,
            "fin_flag_count": 2,
            "syn_flag_count": 1,
            "rst_flag_count": 0,
            "psh_flag_count": 12,
            "ack_flag_count": 60,
            "destination_port": 443,
        },
        # 2. SSH Brute-force
        {
            "name": "SSH Brute-force",
            "duration": 12.5,
            "total_fwd_packets": 45,
            "total_bwd_packets": 18,
            "total_length_fwd_packets": 2800,
            "total_length_bwd_packets": 1200,
            "fwd_packet_length_mean": 62.2,
            "bwd_packet_length_mean": 66.7,
            "packet_length_mean": 63.5,
            "packet_length_std": 18.0,
            "fin_flag_count": 0,
            "syn_flag_count": 42,
            "rst_flag_count": 15,
            "psh_flag_count": 8,
            "ack_flag_count": 20,
            "destination_port": 22,
        },
        # 3. Port Scan
        {
            "name": "Port Scan",
            "duration": 3.1,
            "total_fwd_packets": 68,
            "total_bwd_packets": 4,
            "total_length_fwd_packets": 2720,
            "total_length_bwd_packets": 160,
            "fwd_packet_length_mean": 40.0,
            "bwd_packet_length_mean": 40.0,
            "packet_length_mean": 40.0,
            "packet_length_std": 5.0,
            "fin_flag_count": 0,
            "syn_flag_count": 65,
            "rst_flag_count": 3,
            "psh_flag_count": 0,
            "ack_flag_count": 2,
            "destination_port": 80,
        },
        # 4. Potential Zero-day / High anomaly
        {
            "name": "Unknown Anomalous Traffic",
            "duration": 0.8,
            "total_fwd_packets": 320,
            "total_bwd_packets": 15,
            "total_length_fwd_packets": 45000,
            "total_length_bwd_packets": 900,
            "fwd_packet_length_mean": 140.6,
            "bwd_packet_length_mean": 60.0,
            "packet_length_mean": 137.0,
            "packet_length_std": 85.0,
            "fin_flag_count": 1,
            "syn_flag_count": 8,
            "rst_flag_count": 0,
            "psh_flag_count": 280,
            "ack_flag_count": 40,
            "destination_port": 8080,
        },
        # 5. Normal DNS
        {
            "name": "Normal DNS Query",
            "duration": 0.05,
            "total_fwd_packets": 1,
            "total_bwd_packets": 1,
            "total_length_fwd_packets": 64,
            "total_length_bwd_packets": 128,
            "fwd_packet_length_mean": 64.0,
            "bwd_packet_length_mean": 128.0,
            "packet_length_mean": 96.0,
            "packet_length_std": 45.0,
            "fin_flag_count": 0,
            "syn_flag_count": 0,
            "rst_flag_count": 0,
            "psh_flag_count": 0,
            "ack_flag_count": 0,
            "destination_port": 53,
        },
    ]


def main():
    setup_logger(log_level="INFO")

    console.print(Panel.fit(
        "[bold cyan]AEGIS-Ω[/bold cyan] — Multi-Stage Hybrid IDS Pipeline Demo\n"
        "[dim]The Final Shield • Zero-Trust Cascading Architecture[/dim]",
        border_style="cyan",
    ))

    # Initialize components
    extractor = FeatureExtractor()

    detectors = [
        RuleBasedDetector(config={"enabled": True}),
        MLClassifierDetector(config={"enabled": True, "threshold": 0.72}),
        AnomalyDetector(config={"enabled": True, "threshold": 0.65, "contamination": 0.08}),
    ]

    pipeline = AegisPipeline(
        detectors=detectors,
        early_stop_on_malicious=True,
        confidence_threshold=0.85,
    )

    console.print("\n[bold]Loading detection engines...[/bold]")
    pipeline.load_all()

    # Process sample flows
    flows = create_sample_flows()
    console.print(f"\n[bold]Processing {len(flows)} synthetic flows through AEGIS-Ω pipeline...[/bold]\n")

    results_table = Table(
        title="AEGIS-Ω Detection Results",
        box=box.ROUNDED,
        show_lines=True,
        header_style="bold magenta",
    )
    results_table.add_column("Flow", style="cyan", no_wrap=True)
    results_table.add_column("Decision", justify="center")
    results_table.add_column("Threat Level", justify="center")
    results_table.add_column("Confidence", justify="right")
    results_table.add_column("Triggered Stage", style="yellow")
    results_table.add_column("Time (ms)", justify="right")

    for flow in flows:
        name = flow.pop("name")
        features = extractor.extract(flow)
        result = pipeline.process(features)

        decision = "MALICIOUS" if result["is_malicious"] else "BENIGN"
        decision_style = "[bold red]MALICIOUS[/bold red]" if result["is_malicious"] else "[bold green]BENIGN[/bold green]"

        threat = result["threat_level"].upper()
        conf = f"{result['confidence']:.2%}"
        stage = result["triggered_stage"] or "—"
        t_ms = f"{result['processing_time_ms']:.2f}"

        results_table.add_row(name, decision_style, threat, conf, stage, t_ms)

    console.print(results_table)

    # Stats
    stats = pipeline.get_stats()
    console.print("\n[bold]Pipeline Statistics[/bold]")
    console.print(f"  Total processed : {stats['total_processed']}")
    console.print(f"  Malicious       : {stats['malicious_detected']}")
    console.print(f"  Benign          : {stats['benign']}")
    console.print(f"  Stage stops     : {stats['stage_stops']}")

    console.print(Panel.fit(
        "[bold green]Demo completed successfully.[/bold green]\n"
        "This is the foundation of AEGIS-Ω. Next steps: real Zeek integration, "
        "trained models on CICIDS2017/UNSW-NB15, Kafka pipeline, and response actions.",
        border_style="green",
    ))


if __name__ == "__main__":
    main()
