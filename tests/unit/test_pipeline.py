"""Smoke tests for the multi-stage pipeline."""

from aegis_omega.core.pipeline import AegisPipeline
from aegis_omega.core.base_detector import BaseDetector, DetectionResult, ThreatLevel


class AlwaysBenign(BaseDetector):
    def load(self):
        self.is_loaded = True

    def predict(self, features):
        return DetectionResult(
            detector_name=self.name,
            is_malicious=False,
            confidence=0.95,
            threat_level=ThreatLevel.BENIGN,
            label="benign",
        )


class AlwaysMalicious(BaseDetector):
    def load(self):
        self.is_loaded = True

    def predict(self, features):
        return DetectionResult(
            detector_name=self.name,
            is_malicious=True,
            confidence=0.97,
            threat_level=ThreatLevel.CRITICAL,
            label="critical_attack",
        )


def test_pipeline_early_stop():
    pipe = AegisPipeline(
        detectors=[AlwaysMalicious(name="sig"), AlwaysBenign(name="ml")],
        early_stop_on_malicious=True,
        confidence_threshold=0.85,
    )
    pipe.load_all()
    result = pipe.process({"duration": 1.0})
    assert result["is_malicious"] is True
    assert result["triggered_stage"] == "sig"
    assert pipe.get_stats()["stage_stops"]["sig"] == 1


def test_pipeline_all_benign():
    pipe = AegisPipeline(
        detectors=[AlwaysBenign(name="a"), AlwaysBenign(name="b")],
        early_stop_on_malicious=True,
    )
    pipe.load_all()
    result = pipe.process({})
    assert result["is_malicious"] is False
    assert result["label"] == "benign"
