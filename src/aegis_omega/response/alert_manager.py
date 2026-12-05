"""
Alert & Response Manager for AEGIS-Ω
"""

from typing import Any, Dict, List, Optional
from datetime import datetime
from aegis_omega.utils.logger import logger
from rich.console import Console

console = Console()


class AlertManager:
    """
    Handles alerting and (future) automated response actions.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.enabled = self.config.get("enabled", True)
        self.actions = self.config.get("actions", ["log", "alert"])
        self.alerts_history: List[Dict[str, Any]] = []

    def handle(self, decision: Dict[str, Any], flow_meta: Optional[Dict[str, Any]] = None) -> None:
        """Process a pipeline decision and trigger configured actions."""
        if not self.enabled or not decision.get("is_malicious"):
            return

        alert = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "threat_level": decision.get("threat_level"),
            "label": decision.get("label"),
            "confidence": decision.get("confidence"),
            "triggered_stage": decision.get("triggered_stage"),
            "processing_time_ms": decision.get("processing_time_ms"),
            "flow_meta": flow_meta or {},
        }

        self.alerts_history.append(alert)

        if "log" in self.actions:
            logger.warning(
                f"[ALERT] {alert['threat_level'].upper()} | "
                f"{alert['label']} | conf={alert['confidence']:.2%} | "
                f"stage={alert['triggered_stage']}"
            )

        if "alert" in self.actions:
            self._console_alert(alert)

        # Future: "block", "webhook", "email", "soar_integration"...

    def _console_alert(self, alert: Dict[str, Any]) -> None:
        color = {
            "critical": "bold red",
            "malicious": "red",
            "suspicious": "yellow",
        }.get(alert["threat_level"], "white")

        console.print(
            f"[{color}]⚠ AEGIS-Ω ALERT[/{color}] "
            f"| Level: {alert['threat_level'].upper()} "
            f"| Label: {alert['label']} "
            f"| Confidence: {alert['confidence']:.1%} "
            f"| Stage: {alert['triggered_stage']}"
        )

    def get_recent_alerts(self, limit: int = 20) -> List[Dict[str, Any]]:
        return self.alerts_history[-limit:]
