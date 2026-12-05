"""
Signature-based Detection Engine for AEGIS-Ω
Fast first-stage filter for known threats.
"""

from typing import Any, Dict, List, Optional
import time
from aegis_omega.utils.logger import logger

from ...core.base_detector import BaseDetector, DetectionResult, ThreatLevel


class RuleBasedDetector(BaseDetector):
    """
    Lightweight rule engine that mimics Suricata-style signature detection.
    In production this would load real Suricata rules or custom YARA-like rules.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        super().__init__(name="signature_engine", config=config or {})
        self.rules: List[Dict[str, Any]] = []

    def load(self) -> None:
        """Load built-in high-confidence rules (demo set)."""
        # Demo rules — in real system these come from files / Suricata
        self.rules = [
            {
                "id": "AEGIS-SSH-BRUTE",
                "description": "Possible SSH brute-force",
                "conditions": {
                    "destination_port": 22,
                    "syn_flag_count": {"min": 10},
                    "duration": {"max": 30},
                },
                "threat_level": ThreatLevel.MALICIOUS,
                "confidence": 0.92,
                "label": "ssh_bruteforce",
            },
            {
                "id": "AEGIS-PORTSCAN",
                "description": "Port scanning behavior",
                "conditions": {
                    "syn_flag_count": {"min": 20},
                    "ack_flag_count": {"max": 2},
                    "total_fwd_packets": {"min": 15},
                },
                "threat_level": ThreatLevel.MALICIOUS,
                "confidence": 0.88,
                "label": "port_scan",
            },
            {
                "id": "AEGIS-HTTP-FLOOD",
                "description": "Possible HTTP flood / DoS",
                "conditions": {
                    "destination_port": 80,
                    "flow_packets_per_sec": {"min": 500},
                    "duration": {"max": 10},
                },
                "threat_level": ThreatLevel.CRITICAL,
                "confidence": 0.90,
                "label": "http_flood",
            },
            {
                "id": "AEGIS-DNS-TUNNEL",
                "description": "Suspicious DNS activity (possible tunneling)",
                "conditions": {
                    "destination_port": 53,
                    "total_length_fwd_packets": {"min": 800},
                    "flow_bytes_per_sec": {"min": 2000},
                },
                "threat_level": ThreatLevel.SUSPICIOUS,
                "confidence": 0.78,
                "label": "dns_tunneling_suspect",
            },
        ]
        self.is_loaded = True
        logger.info(f"Signature engine loaded {len(self.rules)} rules")

    def _match_rule(self, features: Dict[str, Any], rule: Dict[str, Any]) -> bool:
        """Check if a feature vector matches a rule's conditions."""
        conditions = rule.get("conditions", {})
        for key, expected in conditions.items():
            value = features.get(key)
            if value is None:
                return False

            if isinstance(expected, dict):
                if "min" in expected and value < expected["min"]:
                    return False
                if "max" in expected and value > expected["max"]:
                    return False
            else:
                if value != expected:
                    return False
        return True

    def predict(self, features: Dict[str, Any]) -> DetectionResult:
        start = time.perf_counter()

        if not self.is_loaded:
            self.load()

        matched_rule = None
        for rule in self.rules:
            if self._match_rule(features, rule):
                matched_rule = rule
                break

        elapsed = (time.perf_counter() - start) * 1000

        if matched_rule:
            return DetectionResult(
                detector_name=self.name,
                is_malicious=True,
                confidence=matched_rule["confidence"],
                threat_level=matched_rule["threat_level"],
                label=matched_rule["label"],
                details={
                    "rule_id": matched_rule["id"],
                    "description": matched_rule["description"],
                },
                processing_time_ms=elapsed,
            )

        return DetectionResult(
            detector_name=self.name,
            is_malicious=False,
            confidence=0.95,  # High confidence it's not a known signature
            threat_level=ThreatLevel.BENIGN,
            label="no_signature_match",
            details={},
            processing_time_ms=elapsed,
        )
