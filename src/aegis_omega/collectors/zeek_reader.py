"""
Zeek Log Reader for AEGIS-Ω
Supports conn.log, http.log, dns.log, ssl.log, files.log and more.
Parses Zeek TSV format (with #fields header) into structured flow records.
"""

from __future__ import annotations
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Union
from datetime import datetime
import gzip
from aegis_omega.utils.logger import logger


class ZeekLogReader:
    """
    High-performance Zeek log parser.
    Handles both plain and gzipped Zeek logs.
    """

    # Mapping of common Zeek fields to AEGIS-Ω internal feature names
    CONN_FIELD_MAP = {
        "ts": "timestamp",
        "uid": "uid",
        "id.orig_h": "src_ip",
        "id.orig_p": "src_port",
        "id.resp_h": "dst_ip",
        "id.resp_p": "dst_port",
        "proto": "protocol",
        "service": "service",
        "duration": "duration",
        "orig_bytes": "total_length_fwd_packets",
        "resp_bytes": "total_length_bwd_packets",
        "conn_state": "conn_state",
        "missed_bytes": "missed_bytes",
        "orig_pkts": "total_fwd_packets",
        "orig_ip_bytes": "orig_ip_bytes",
        "resp_pkts": "total_bwd_packets",
        "resp_ip_bytes": "resp_ip_bytes",
        "history": "history",
    }

    def __init__(self, log_dir: Optional[Union[str, Path]] = None):
        self.log_dir = Path(log_dir) if log_dir else Path("data/raw/zeek")
        self.log_dir.mkdir(parents=True, exist_ok=True)

    def _open_log(self, path: Path):
        if path.suffix == ".gz":
            return gzip.open(path, "rt", encoding="utf-8", errors="replace")
        return open(path, "r", encoding="utf-8", errors="replace")

    def parse_file(self, filepath: Union[str, Path]) -> Generator[Dict[str, Any], None, None]:
        """
        Parse a single Zeek log file and yield structured records.
        """
        path = Path(filepath)
        if not path.exists():
            logger.warning(f"Zeek log not found: {path}")
            return

        fields: List[str] = []
        types: List[str] = []

        with self._open_log(path) as f:
            for line in f:
                line = line.rstrip("\n")
                if not line or line.startswith("#close"):
                    continue

                if line.startswith("#fields"):
                    fields = line.split("\t")[1:]
                    continue
                if line.startswith("#types"):
                    types = line.split("\t")[1:]
                    continue
                if line.startswith("#"):
                    continue

                if not fields:
                    continue

                values = line.split("\t")
                if len(values) != len(fields):
                    continue

                record: Dict[str, Any] = {}
                for field, value, ftype in zip(fields, values, types or ["string"] * len(fields)):
                    if value in ("-", "(empty)"):
                        record[field] = None
                    elif ftype in ("time", "interval"):
                        try:
                            record[field] = float(value)
                        except ValueError:
                            record[field] = value
                    elif ftype in ("count", "int", "port"):
                        try:
                            record[field] = int(value)
                        except ValueError:
                            record[field] = 0
                    elif ftype == "bool":
                        record[field] = value.lower() in ("T", "true", "1")
                    else:
                        record[field] = value

                # Normalize to AEGIS-Ω feature schema
                yield self._normalize_conn_record(record)

    def _normalize_conn_record(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        """Convert Zeek conn.log style record into AEGIS-Ω feature dict."""
        features: Dict[str, Any] = {}

        for zeek_name, aegis_name in self.CONN_FIELD_MAP.items():
            if zeek_name in raw and raw[zeek_name] is not None:
                features[aegis_name] = raw[zeek_name]

        # Derived / convenience fields
        features["destination_port"] = features.get("dst_port", 0)
        features["source_port"] = features.get("src_port", 0)

        duration = float(features.get("duration") or 0.0)
        orig_pkts = int(features.get("total_fwd_packets") or 0)
        resp_pkts = int(features.get("total_bwd_packets") or 0)
        orig_bytes = int(features.get("total_length_fwd_packets") or 0)
        resp_bytes = int(features.get("total_length_bwd_packets") or 0)

        features["duration"] = duration
        features["total_fwd_packets"] = orig_pkts
        features["total_bwd_packets"] = resp_pkts
        features["total_length_fwd_packets"] = orig_bytes
        features["total_length_bwd_packets"] = resp_bytes

        if duration > 0:
            features["flow_packets_per_sec"] = (orig_pkts + resp_pkts) / duration
            features["flow_bytes_per_sec"] = (orig_bytes + resp_bytes) / duration
        else:
            features["flow_packets_per_sec"] = 0.0
            features["flow_bytes_per_sec"] = 0.0

        features["fwd_packet_length_mean"] = (orig_bytes / orig_pkts) if orig_pkts else 0.0
        features["bwd_packet_length_mean"] = (resp_bytes / resp_pkts) if resp_pkts else 0.0
        features["packet_length_mean"] = (
            (orig_bytes + resp_bytes) / (orig_pkts + resp_pkts)
            if (orig_pkts + resp_pkts) else 0.0
        )
        features["packet_length_std"] = 0.0  # Zeek doesn't provide this directly

        # Flag counts from history string (approximate)
        history = str(raw.get("history") or "")
        features["syn_flag_count"] = history.count("S") + history.count("s")
        features["ack_flag_count"] = history.count("A") + history.count("a")
        features["fin_flag_count"] = history.count("F") + history.count("f")
        features["rst_flag_count"] = history.count("R") + history.count("r")
        features["psh_flag_count"] = history.count("P") + history.count("p")

        # Keep original fields for richer context
        features["_raw"] = raw
        features["_source"] = "zeek"

        return features

    def read_conn_logs(self, pattern: str = "conn.*") -> Generator[Dict[str, Any], None, None]:
        """Yield all records from conn.log files matching pattern."""
        files = sorted(self.log_dir.glob(pattern)) + sorted(self.log_dir.glob(f"{pattern}.gz"))
        if not files:
            logger.warning(f"No Zeek conn logs found in {self.log_dir} matching {pattern}")
            return

        for fpath in files:
            logger.info(f"Reading Zeek log: {fpath.name}")
            yield from self.parse_file(fpath)

    def read_multiple(self, log_types: List[str] = None) -> Generator[Dict[str, Any], None, None]:
        """
        Read multiple Zeek log types.
        Default: conn.log (most important for IDS).
        """
        log_types = log_types or ["conn"]
        for log_type in log_types:
            yield from self.read_conn_logs(pattern=f"{log_type}.*")


def create_sample_zeek_conn_log(output_path: Union[str, Path]) -> Path:
    """Create a realistic sample Zeek conn.log for testing."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    content = """#separator \\x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#path	conn
#open	2026-12-05-21-00-00
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service	duration	orig_bytes	resp_bytes	conn_state	local_orig	local_resp	missed_bytes	history	orig_pkts	orig_ip_bytes	resp_pkts	resp_ip_bytes	tunnel_parents
#types	time	string	addr	port	addr	port	enum	string	interval	count	count	string	bool	bool	count	string	count	count	count	count	set[string]
1733430001.123456	C123abc	192.168.1.10	54321	93.184.216.34	443	tcp	ssl	4.215	3200	18500	SF	T	F	0	ShADadfF	28	3400	35	18700	-
1733430005.234567	C456def	10.0.0.5	22	10.0.0.1	22	tcp	ssh	12.480	2800	1200	S0	T	T	0	S	45	3000	18	1400	-
1733430010.345678	C789ghi	192.168.1.50	12345	192.168.1.1	80	tcp	http	3.100	2720	160	REJ	T	T	0	Sr	68	2900	4	200	-
1733430015.456789	Cabc012	172.16.0.8	45678	8.8.8.8	53	udp	dns	0.045	64	128	SF	T	F	0	Dd	1	92	1	156	-
1733430020.567890	Cdef345	10.0.0.99	33333	10.0.0.10	8080	tcp	-	0.820	45000	900	SF	T	T	0	ShAPadfF	320	45200	15	1100	-
#close	2026-12-05-21-05-00
"""
    path.write_text(content)
    logger.info(f"Created sample Zeek conn.log at {path}")
    return path
