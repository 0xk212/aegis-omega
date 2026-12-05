"""
Unsupervised Anomaly Detection Engine for AEGIS-Ω
Catches zero-day and unknown attacks using Isolation Forest (default)
or DBSCAN.
"""

from typing import Any, Dict, List, Optional
import time
from pathlib import Path
import numpy as np
from aegis_omega.utils.logger import logger

from ...core.base_detector import BaseDetector, DetectionResult, ThreatLevel


class AnomalyDetector(BaseDetector):
    """
    Isolation Forest based anomaly detector.
    Excellent for high-dimensional network flow data and unknown threats.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        super().__init__(name="anomaly_detector", config=config or {})
        self.model = None
        self.feature_names: List[str] = []
        self.contamination = self.config.get("contamination", 0.05)
        self.threshold = self.config.get("threshold", 0.70)
        self.model_path = self.config.get("model_path", "data/models/anomaly_detector.joblib")

    def load(self) -> None:
        model_file = Path(self.model_path)

        if model_file.exists():
            import joblib
            data = joblib.load(model_file)
            self.model = data["model"]
            self.feature_names = data["feature_names"]
            logger.info(f"Loaded anomaly model from {self.model_path}")
        else:
            logger.warning(
                f"No anomaly model found at {self.model_path}. "
                "Creating a demo IsolationForest."
            )
            self._create_demo_model()

        self.is_loaded = True

    def _create_demo_model(self) -> None:
        self.feature_names = [
            "duration", "total_fwd_packets", "total_bwd_packets",
            "total_length_fwd_packets", "total_length_bwd_packets",
            "fwd_packet_length_mean", "bwd_packet_length_mean",
            "flow_bytes_per_sec", "flow_packets_per_sec",
            "packet_length_mean", "packet_length_std",
            "fin_flag_count", "syn_flag_count", "rst_flag_count",
            "psh_flag_count", "ack_flag_count",
        ]
        try:
            from sklearn.ensemble import IsolationForest
            rng = np.random.RandomState(42)
            X_normal = rng.normal(loc=40, scale=15, size=(1500, len(self.feature_names)))
            X_normal = np.clip(X_normal, 0, None)
            self.model = IsolationForest(
                n_estimators=100, contamination=self.contamination,
                random_state=42, n_jobs=-1,
            )
            self.model.fit(X_normal)
            logger.info("Demo IsolationForest trained on synthetic normal traffic")
        except ImportError:
            logger.warning("scikit-learn not available — Anomaly detector uses heuristic")
            self.model = None

    def _vectorize(self, features: Dict[str, Any]) -> np.ndarray:
        vector = []
        for name in self.feature_names:
            value = features.get(name, 0.0)
            try:
                vector.append(float(value))
            except (TypeError, ValueError):
                vector.append(0.0)
        return np.array(vector, dtype=np.float32).reshape(1, -1)

    def predict(self, features: Dict[str, Any]) -> DetectionResult:
        start = time.perf_counter()

        if not self.is_loaded:
            self.load()

        if self.model is None:
            syn = float(features.get("syn_flag_count", 0))
            pps = float(features.get("flow_packets_per_sec", 0))
            bytes_s = float(features.get("flow_bytes_per_sec", 0))
            score = min(0.99, (syn/40)*0.4 + (pps/800)*0.3 + (bytes_s/20000)*0.3)
            is_anomaly = score >= self.threshold
            elapsed = (time.perf_counter() - start) * 1000
            return DetectionResult(
                detector_name=self.name,
                is_malicious=is_anomaly,
                confidence=score if is_anomaly else 1-score,
                threat_level=ThreatLevel.MALICIOUS if is_anomaly else ThreatLevel.BENIGN,
                label="heuristic_anomaly" if is_anomaly else "normal",
                details={"fallback": "no_sklearn"},
                processing_time_ms=elapsed,
            )

        X = self._vectorize(features)

        # IsolationForest: -1 = anomaly, 1 = normal
        prediction = self.model.predict(X)[0]
        # decision_function: lower (more negative) = more anomalous
        score = self.model.decision_function(X)[0]

        # Convert score to a 0-1 anomaly confidence (simple normalization)
        # Typical decision_function range roughly [-0.5, 0.5]
        anomaly_score = float(1.0 / (1.0 + np.exp(score * 3)))  # sigmoid-like

        is_anomaly = prediction == -1 or anomaly_score >= self.threshold

        threat_level = ThreatLevel.BENIGN
        label = "normal"

        if is_anomaly:
            if anomaly_score >= 0.90:
                threat_level = ThreatLevel.CRITICAL
                label = "high_anomaly_zero_day_suspect"
            elif anomaly_score >= 0.80:
                threat_level = ThreatLevel.MALICIOUS
                label = "anomaly_detected"
            else:
                threat_level = ThreatLevel.SUSPICIOUS
                label = "mild_anomaly"

        elapsed = (time.perf_counter() - start) * 1000

        return DetectionResult(
            detector_name=self.name,
            is_malicious=is_anomaly,
            confidence=anomaly_score if is_anomaly else (1.0 - anomaly_score),
            threat_level=threat_level,
            label=label,
            details={
                "anomaly_score": round(anomaly_score, 4),
                "raw_decision_score": round(float(score), 4),
                "method": "IsolationForest",
            },
            processing_time_ms=elapsed,
        )
