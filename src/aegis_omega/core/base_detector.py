"""
Base classes for all detection engines in AEGIS-Ω.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional
import time


class ThreatLevel(Enum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    CRITICAL = "critical"


@dataclass
class DetectionResult:
    """Standardized result returned by every detector."""
    detector_name: str
    is_malicious: bool
    confidence: float
    threat_level: ThreatLevel
    label: str = "unknown"
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
    processing_time_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "detector_name": self.detector_name,
            "is_malicious": self.is_malicious,
            "confidence": round(self.confidence, 4),
            "threat_level": self.threat_level.value,
            "label": self.label,
            "details": self.details,
            "timestamp": self.timestamp,
            "processing_time_ms": round(self.processing_time_ms, 3),
        }


class BaseDetector(ABC):
    """
    Abstract base class for all AEGIS-Ω detectors.
    Every detector must implement `predict` and `load`.
    """

    def __init__(self, name: str, config: Optional[Dict[str, Any]] = None):
        self.name = name
        self.config = config or {}
        self.enabled = self.config.get("enabled", True)
        self.is_loaded = False

    @abstractmethod
    def load(self) -> None:
        """Load model / rules into memory."""
        pass

    @abstractmethod
    def predict(self, features: Dict[str, Any]) -> DetectionResult:
        """
        Run detection on a single feature vector / flow.
        Must return a DetectionResult.
        """
        pass

    def predict_batch(self, features_list: List[Dict[str, Any]]) -> List[DetectionResult]:
        """Default batch implementation (can be overridden for performance)."""
        return [self.predict(f) for f in features_list]

    def __repr__(self) -> str:
        status = "loaded" if self.is_loaded else "not loaded"
        return f"<{self.__class__.__name__} name='{self.name}' status='{status}'>"
