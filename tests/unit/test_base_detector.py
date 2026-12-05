"""Unit tests for core detection result and base detector interface."""

import time
from aegis_omega.core.base_detector import DetectionResult, ThreatLevel, BaseDetector


def test_detection_result_to_dict():
    r = DetectionResult(
        detector_name="test",
        is_malicious=True,
        confidence=0.91,
        threat_level=ThreatLevel.MALICIOUS,
        label="test_attack",
        details={"rule": "R1"},
        processing_time_ms=1.23,
    )
    d = r.to_dict()
    assert d["detector_name"] == "test"
    assert d["is_malicious"] is True
    assert d["confidence"] == 0.91
    assert d["threat_level"] == "malicious"
    assert d["label"] == "test_attack"
    assert "rule" in d["details"]


def test_threat_level_values():
    assert ThreatLevel.BENIGN.value == "benign"
    assert ThreatLevel.CRITICAL.value == "critical"


class DummyDetector(BaseDetector):
    def load(self):
        self.is_loaded = True

    def predict(self, features):
        return DetectionResult(
            detector_name=self.name,
            is_malicious=False,
            confidence=0.99,
            threat_level=ThreatLevel.BENIGN,
            label="benign",
        )


def test_dummy_detector():
    det = DummyDetector(name="dummy", config={"enabled": True})
    det.load()
    assert det.is_loaded
    result = det.predict({})
    assert result.is_malicious is False
    assert result.confidence == 0.99
