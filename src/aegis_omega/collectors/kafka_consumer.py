"""
Kafka High-Throughput Ingestion for AEGIS-Ω
Provides both a real Kafka consumer (when kafka-python is available)
and a high-quality in-memory / file-based mock for development.
"""

from __future__ import annotations
from typing import Any, Callable, Dict, Generator, List, Optional
import json
import time
import threading
from queue import Queue, Empty
from aegis_omega.utils.logger import logger


class KafkaIngestor:
    """
    Unified high-speed traffic ingestion interface.
    """

    def __init__(
        self,
        bootstrap_servers: str = "localhost:9092",
        topic: str = "aegis.network.flows",
        group_id: str = "aegis-omega-detector",
        use_mock: bool = True,
    ):
        self.bootstrap_servers = bootstrap_servers
        self.topic = topic
        self.group_id = group_id
        self.use_mock = use_mock
        self._consumer = None
        self._running = False
        self._queue: Queue = Queue(maxsize=10000)
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self.use_mock:
            logger.info("KafkaIngestor started in MOCK mode (high-speed simulation)")
            self._running = True
            return

        try:
            from kafka import KafkaConsumer
            self._consumer = KafkaConsumer(
                self.topic,
                bootstrap_servers=self.bootstrap_servers,
                group_id=self.group_id,
                auto_offset_reset="latest",
                enable_auto_commit=True,
                value_deserializer=lambda m: json.loads(m.decode("utf-8")),
                max_poll_records=500,
                fetch_max_bytes=10 * 1024 * 1024,
            )
            self._running = True
            self._thread = threading.Thread(target=self._poll_loop, daemon=True)
            self._thread.start()
            logger.info(f"Kafka consumer connected → {self.bootstrap_servers} | topic={self.topic}")
        except ImportError:
            logger.warning("kafka-python not installed. Falling back to MOCK mode.")
            self.use_mock = True
            self._running = True
        except Exception as e:
            logger.error(f"Failed to connect to Kafka: {e}. Using MOCK mode.")
            self.use_mock = True
            self._running = True

    def _poll_loop(self) -> None:
        while self._running and self._consumer:
            try:
                records = self._consumer.poll(timeout_ms=500, max_records=200)
                for tp, messages in records.items():
                    for msg in messages:
                        try:
                            self._queue.put(msg.value, timeout=0.1)
                        except Exception:
                            pass
            except Exception as e:
                logger.error(f"Kafka poll error: {e}")
                time.sleep(1)

    def stop(self) -> None:
        self._running = False
        if self._consumer:
            try:
                self._consumer.close()
            except Exception:
                pass
        logger.info("KafkaIngestor stopped")

    def consume(self, timeout: float = 1.0) -> Generator[Dict[str, Any], None, None]:
        """Yield flow records as they arrive."""
        if self.use_mock:
            yield from self._mock_stream()
            return

        while self._running:
            try:
                item = self._queue.get(timeout=timeout)
                yield item
            except Empty:
                continue

    def _mock_stream(self) -> Generator[Dict[str, Any], None, None]:
        """
        High-speed synthetic flow generator that simulates
        a Kafka topic receiving network telemetry.
        """
        import random
        rng = random.Random(42)
        logger.info("Mock Kafka stream started (simulating high-volume flow telemetry)")

        templates = [
            # Benign
            {"duration": 3.5, "total_fwd_packets": 22, "total_bwd_packets": 28,
             "total_length_fwd_packets": 2800, "total_length_bwd_packets": 15000,
             "syn_flag_count": 1, "ack_flag_count": 45, "destination_port": 443},
            # SSH brute
            {"duration": 15.0, "total_fwd_packets": 55, "total_bwd_packets": 12,
             "total_length_fwd_packets": 3200, "total_length_bwd_packets": 900,
             "syn_flag_count": 48, "rst_flag_count": 20, "destination_port": 22},
            # Port scan
            {"duration": 2.0, "total_fwd_packets": 80, "total_bwd_packets": 3,
             "total_length_fwd_packets": 3200, "total_length_bwd_packets": 120,
             "syn_flag_count": 75, "ack_flag_count": 1, "destination_port": 80},
        ]

        count = 0
        while self._running and count < 50:  # limit for demo
            base = rng.choice(templates).copy()
            # Add jitter
            for k in list(base.keys()):
                if isinstance(base[k], (int, float)) and k != "destination_port":
                    base[k] = max(0, base[k] * rng.uniform(0.7, 1.4))
            base["flow_id"] = f"mock-{count:06d}"
            base["timestamp"] = time.time()
            yield base
            count += 1
            time.sleep(0.02)  # ~50 flows/sec simulation

    def produce_test_message(self, flow: Dict[str, Any]) -> None:
        """Helper for testing — push a message into the internal queue."""
        self._queue.put(flow)
