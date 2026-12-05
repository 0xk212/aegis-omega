"""
Supervised Machine Learning Detector for AEGIS-Ω
Uses Random Forest as default (excellent balance of speed & accuracy).
"""

from typing import Any, Dict, List, Optional
import time
from pathlib import Path
import numpy as np
from aegis_omega.utils.logger import logger

from ...core.base_detector import BaseDetector, DetectionResult, ThreatLevel


class MLClassifierDetector(BaseDetector):
    """
    Random Forest based classifier.
    In production the model is trained offline on CICIDS / UNSW-NB15 style datasets
    and loaded from disk.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        super().__init__(name="ml_classifier", config=config or {})
        self.model = None
        self.feature_names: List[str] = []
        self.threshold = self.config.get("threshold", 0.75)
        self.model_path = self.config.get("model_path", "data/models/ml_classifier.joblib")

    def load(self) -> None:
        """Load pre-trained model or create a lightweight demo model."""
        model_file = Path(self.model_path)

        if model_file.exists():
            import joblib
            data = joblib.load(model_file)
            self.model = data["model"]
            self.feature_names = data["feature_names"]
            logger.info(f"Loaded ML model from {self.model_path}")
        else:
            # Create a simple demo model so the pipeline works out-of-the-box
            logger.warning(
                f"No trained model found at {self.model_path}. "
                "Creating a lightweight demo RandomForest for demonstration."
            )
            self._create_demo_model()

        self.is_loaded = True

    def _create_demo_model(self) -> None:
        """Train a tiny RandomForest on synthetic data for demo purposes."""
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
            from sklearn.ensemble import RandomForestClassifier
            rng = np.random.RandomState(42)
            n_samples = 2000
            X_benign = rng.normal(loc=50, scale=20, size=(n_samples // 2, len(self.feature_names)))
            X_benign = np.clip(X_benign, 0, None)
            y_benign = np.zeros(n_samples // 2)
            X_mal = rng.normal(loc=120, scale=40, size=(n_samples // 2, len(self.feature_names)))
            X_mal[:, 12] = rng.randint(15, 80, size=n_samples // 2)
            X_mal[:, 8] = rng.uniform(300, 2000, size=n_samples // 2)
            X_mal = np.clip(X_mal, 0, None)
            y_mal = np.ones(n_samples // 2)
            X = np.vstack([X_benign, X_mal])
            y = np.concatenate([y_benign, y_mal])
            self.model = RandomForestClassifier(
                n_estimators=80, max_depth=12, random_state=42, n_jobs=-1, class_weight="balanced",
            )
            self.model.fit(X, y)
            logger.info("Demo RandomForest model trained successfully")
        except ImportError:
            logger.warning("scikit-learn not available — ML detector will use heuristic rules")
            self.model = None

    def _vectorize(self, features: Dict[str, Any]) -> np.ndarray:
        """Convert feature dict to ordered numpy vector."""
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
            # Heuristic fallback when sklearn is unavailable
            syn = float(features.get("syn_flag_count", 0))
            pps = float(features.get("flow_packets_per_sec", 0))
            score = min(0.99, (syn / 50.0) * 0.6 + (pps / 1000.0) * 0.4)
            is_mal = score >= self.threshold
            elapsed = (time.perf_counter() - start) * 1000
            return DetectionResult(
                detector_name=self.name,
                is_malicious=is_mal,
                confidence=score if is_mal else 1.0 - score,
                threat_level=ThreatLevel.MALICIOUS if is_mal else ThreatLevel.BENIGN,
                label="heuristic_ml" if is_mal else "benign",
                details={"fallback": "no_sklearn"},
                processing_time_ms=elapsed,
            )

        X = self._vectorize(features)
        proba = self.model.predict_proba(X)[0]
        # Assuming class 1 = malicious
        malicious_proba = float(proba[1]) if len(proba) > 1 else float(proba[0])

        is_malicious = malicious_proba >= self.threshold
        threat_level = ThreatLevel.BENIGN
        label = "benign"

        if is_malicious:
            if malicious_proba >= 0.92:
                threat_level = ThreatLevel.CRITICAL
                label = "ml_high_confidence_attack"
            elif malicious_proba >= 0.85:
                threat_level = ThreatLevel.MALICIOUS
                label = "ml_detected_attack"
            else:
                threat_level = ThreatLevel.SUSPICIOUS
                label = "ml_suspicious"

        elapsed = (time.perf_counter() - start) * 1000

        return DetectionResult(
            detector_name=self.name,
            is_malicious=is_malicious,
            confidence=malicious_proba if is_malicious else (1.0 - malicious_proba),
            threat_level=threat_level,
            label=label,
            details={
                "malicious_probability": round(malicious_proba, 4),
                "model_type": "RandomForest",
            },
            processing_time_ms=elapsed,
        )
