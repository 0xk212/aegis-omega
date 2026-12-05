"""
AEGIS-Ω Multi-Stage Detection Pipeline
Zero-Trust Cascading Architecture
"""

from typing import Any, Dict, List, Optional
import time
from aegis_omega.utils.logger import logger

from .base_detector import BaseDetector, DetectionResult, ThreatLevel


class AegisPipeline:
    """
    Core orchestrator of AEGIS-Ω.
    
    Implements a cascading multi-stage detection pipeline:
    Signature → ML → Deep Learning → Anomaly Detection
    
    Early stopping when a stage confidently marks traffic as malicious
    (Zero-Trust principle).
    """

    def __init__(
        self,
        detectors: List[BaseDetector],
        early_stop_on_malicious: bool = True,
        confidence_threshold: float = 0.85,
    ):
        self.detectors = [d for d in detectors if d.enabled]
        self.early_stop_on_malicious = early_stop_on_malicious
        self.confidence_threshold = confidence_threshold
        self._stats = {
            "total_processed": 0,
            "malicious_detected": 0,
            "benign": 0,
            "stage_stops": {d.name: 0 for d in self.detectors},
        }

        logger.info(f"AEGIS-Ω Pipeline initialized with {len(self.detectors)} stages")
        for i, det in enumerate(self.detectors, 1):
            logger.info(f"  Stage {i}: {det.name}")

    def load_all(self) -> None:
        """Load all detectors."""
        for detector in self.detectors:
            try:
                detector.load()
                logger.info(f"Loaded detector: {detector.name}")
            except Exception as e:
                logger.error(f"Failed to load {detector.name}: {e}")
                raise

    def process(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """
        Process a single flow / feature vector through the pipeline.
        
        Returns a comprehensive decision report.
        """
        start_time = time.perf_counter()
        stage_results: List[DetectionResult] = []
        final_decision = {
            "is_malicious": False,
            "threat_level": ThreatLevel.BENIGN.value,
            "confidence": 0.0,
            "label": "benign",
            "triggered_stage": None,
            "stages": [],
        }

        for detector in self.detectors:
            result = detector.predict(features)
            stage_results.append(result)
            final_decision["stages"].append(result.to_dict())

            # Zero-Trust early stop
            if (
                self.early_stop_on_malicious
                and result.is_malicious
                and result.confidence >= self.confidence_threshold
            ):
                final_decision.update({
                    "is_malicious": True,
                    "threat_level": result.threat_level.value,
                    "confidence": result.confidence,
                    "label": result.label,
                    "triggered_stage": detector.name,
                })
                self._stats["stage_stops"][detector.name] += 1
                break

        # If no early stop, aggregate results (take the strongest signal)
        if not final_decision["is_malicious"] and stage_results:
            # Prefer the highest confidence malicious result, otherwise highest overall
            malicious_results = [r for r in stage_results if r.is_malicious]
            if malicious_results:
                best = max(malicious_results, key=lambda r: r.confidence)
                final_decision.update({
                    "is_malicious": True,
                    "threat_level": best.threat_level.value,
                    "confidence": best.confidence,
                    "label": best.label,
                    "triggered_stage": best.detector_name,
                })
            else:
                best = max(stage_results, key=lambda r: r.confidence)
                final_decision.update({
                    "is_malicious": False,
                    "threat_level": ThreatLevel.BENIGN.value,
                    "confidence": best.confidence,
                    "label": "benign",
                    "triggered_stage": None,
                })

        # Update stats
        self._stats["total_processed"] += 1
        if final_decision["is_malicious"]:
            self._stats["malicious_detected"] += 1
        else:
            self._stats["benign"] += 1

        total_time = (time.perf_counter() - start_time) * 1000
        final_decision["processing_time_ms"] = round(total_time, 3)
        final_decision["pipeline_version"] = "0.1.0-alpha"

        return final_decision

    def process_batch(self, features_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Process multiple flows."""
        return [self.process(f) for f in features_list]

    def get_stats(self) -> Dict[str, Any]:
        """Return pipeline runtime statistics."""
        return self._stats.copy()

    def reset_stats(self) -> None:
        self._stats = {
            "total_processed": 0,
            "malicious_detected": 0,
            "benign": 0,
            "stage_stops": {d.name: 0 for d in self.detectors},
        }
