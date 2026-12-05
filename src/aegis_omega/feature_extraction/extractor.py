"""
Feature Extraction layer for AEGIS-Ω.
Converts raw flow / connection records into normalized feature vectors.
"""

from typing import Any, Dict, List, Optional
import numpy as np
from aegis_omega.utils.logger import logger


class FeatureExtractor:
    """
    Extracts and normalizes features from network flow records.
    Designed to be compatible with Zeek conn.log style data and CICIDS features.
    """

    DEFAULT_FEATURES = [
        "duration",
        "total_fwd_packets",
        "total_bwd_packets",
        "total_length_fwd_packets",
        "total_length_bwd_packets",
        "fwd_packet_length_mean",
        "bwd_packet_length_mean",
        "flow_bytes_per_sec",
        "flow_packets_per_sec",
        "packet_length_mean",
        "packet_length_std",
        "fin_flag_count",
        "syn_flag_count",
        "rst_flag_count",
        "psh_flag_count",
        "ack_flag_count",
    ]

    def __init__(self, feature_list: Optional[List[str]] = None):
        self.feature_list = feature_list or self.DEFAULT_FEATURES

    def extract(self, raw_flow: Dict[str, Any]) -> Dict[str, float]:
        """
        Extract a clean feature dictionary from a raw flow record.
        Missing values are filled with 0.0.
        """
        features = {}
        for name in self.feature_list:
            value = raw_flow.get(name, 0.0)
            try:
                features[name] = float(value)
            except (TypeError, ValueError):
                features[name] = 0.0

        # Derived features (can be expanded)
        if "duration" in features and features["duration"] > 0:
            total_packets = features.get("total_fwd_packets", 0) + features.get("total_bwd_packets", 0)
            total_bytes = features.get("total_length_fwd_packets", 0) + features.get("total_length_bwd_packets", 0)
            features["flow_packets_per_sec"] = total_packets / features["duration"]
            features["flow_bytes_per_sec"] = total_bytes / features["duration"]
        else:
            features["flow_packets_per_sec"] = 0.0
            features["flow_bytes_per_sec"] = 0.0

        return features

    def extract_batch(self, raw_flows: List[Dict[str, Any]]) -> List[Dict[str, float]]:
        return [self.extract(flow) for flow in raw_flows]
