"""
AEGIS-Ω — Advanced Multi-Stage Hybrid Intrusion Detection System
The Final Shield
"""

__version__ = "0.1.0"
__author__ = "0xk212"

from .core.base_detector import BaseDetector, DetectionResult, ThreatLevel
from .core.pipeline import AegisPipeline

__all__ = [
    "AegisPipeline",
    "BaseDetector",
    "DetectionResult",
    "ThreatLevel",
    "__version__",
]
