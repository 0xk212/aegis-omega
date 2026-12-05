"""
Elasticsearch Storage Adapter for AEGIS-Ω
Stores detection results, alerts, and flow metadata for Grafana dashboards.
"""

from __future__ import annotations
from typing import Any, Dict, List, Optional
from datetime import datetime
from pathlib import Path
import json
from aegis_omega.utils.logger import logger


class ElasticsearchStore:
    """
    Dual-mode storage:
    - Real Elasticsearch when available and reachable
    - Local JSONL fallback for development / offline mode
    """

    def __init__(
        self,
        hosts: Optional[List[str]] = None,
        index_prefix: str = "aegis-omega",
        use_local_fallback: bool = True,
    ):
        self.hosts = hosts or ["http://localhost:9200"]
        self.index_prefix = index_prefix
        self.use_local_fallback = use_local_fallback
        self.client = None
        self.local_path = Path("data/processed/alerts")
        self.local_path.mkdir(parents=True, exist_ok=True)
        self._connected = False

        self._try_connect()

    def _try_connect(self) -> None:
        try:
            from elasticsearch import Elasticsearch
            self.client = Elasticsearch(
                self.hosts,
                request_timeout=5,
                max_retries=1,
                retry_on_timeout=False,
            )
            if self.client.ping():
                self._connected = True
                logger.info(f"Connected to Elasticsearch at {self.hosts}")
                self._ensure_index_template()
            else:
                logger.warning("Elasticsearch ping failed — using local JSONL fallback")
                self.client = None
        except Exception as e:
            logger.warning(f"Elasticsearch unavailable ({e}) — local fallback active")
            self.client = None

    def _ensure_index_template(self) -> None:
        if not self.client:
            return
        template_name = f"{self.index_prefix}-template"
        body = {
            "index_patterns": [f"{self.index_prefix}-*"],
            "template": {
                "settings": {"number_of_shards": 1, "number_of_replicas": 0},
                "mappings": {
                    "properties": {
                        "@timestamp": {"type": "date"},
                        "is_malicious": {"type": "boolean"},
                        "threat_level": {"type": "keyword"},
                        "label": {"type": "keyword"},
                        "confidence": {"type": "float"},
                        "triggered_stage": {"type": "keyword"},
                        "processing_time_ms": {"type": "float"},
                        "src_ip": {"type": "ip"},
                        "dst_ip": {"type": "ip"},
                        "destination_port": {"type": "integer"},
                        "detector_results": {"type": "object", "enabled": True},
                    }
                },
            },
        }
        try:
            self.client.indices.put_index_template(name=template_name, body=body)
        except Exception as e:
            logger.debug(f"Index template setup: {e}")

    def _index_name(self) -> str:
        return f"{self.index_prefix}-{datetime.utcnow().strftime('%Y.%m.%d')}"

    def store_detection(
        self,
        decision: Dict[str, Any],
        flow: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Store a single detection result."""
        doc = {
            "@timestamp": datetime.utcnow().isoformat() + "Z",
            "is_malicious": decision.get("is_malicious", False),
            "threat_level": decision.get("threat_level"),
            "label": decision.get("label"),
            "confidence": decision.get("confidence"),
            "triggered_stage": decision.get("triggered_stage"),
            "processing_time_ms": decision.get("processing_time_ms"),
            "stages": decision.get("stages", []),
        }

        if flow:
            doc["src_ip"] = flow.get("src_ip") or flow.get("id.orig_h")
            doc["dst_ip"] = flow.get("dst_ip") or flow.get("id.resp_h")
            doc["destination_port"] = flow.get("destination_port") or flow.get("dst_port")
            doc["protocol"] = flow.get("protocol") or flow.get("proto")
            doc["duration"] = flow.get("duration")
            doc["flow_id"] = flow.get("uid") or flow.get("flow_id")

        # Try Elasticsearch first
        if self.client and self._connected:
            try:
                self.client.index(index=self._index_name(), document=doc)
                return True
            except Exception as e:
                logger.error(f"ES write failed: {e}")
                self._connected = False

        # Local fallback
        if self.use_local_fallback:
            try:
                day_file = self.local_path / f"alerts-{datetime.utcnow().strftime('%Y%m%d')}.jsonl"
                with open(day_file, "a") as f:
                    f.write(json.dumps(doc) + "\n")
                return True
            except Exception as e:
                logger.error(f"Local write failed: {e}")
        return False

    def store_batch(self, items: List[Dict[str, Any]]) -> int:
        success = 0
        for item in items:
            if self.store_detection(item.get("decision", item), item.get("flow")):
                success += 1
        return success
