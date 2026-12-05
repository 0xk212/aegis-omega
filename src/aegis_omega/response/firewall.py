"""
Automated Response & Firewall Integration for AEGIS-Ω
Supports:
  - Logging + Alerting
  - Simulated iptables / nftables blocking
  - Extensible to real firewalls (iptables, firewalld, cloud security groups)
"""

from __future__ import annotations
from typing import Any, Dict, List, Optional, Set
from datetime import datetime, timedelta
from pathlib import Path
import json
import subprocess
from aegis_omega.utils.logger import logger


class FirewallResponder:
    """
    Automated blocking engine.
    In production mode it can call real iptables/nftables.
    In safe/demo mode it only simulates and records the actions.
    """

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        dry_run: bool = True,
        block_duration_minutes: int = 60,
    ):
        self.config = config or {}
        self.dry_run = dry_run
        self.block_duration = timedelta(minutes=block_duration_minutes)
        self.blocked_ips: Dict[str, datetime] = {}
        self.action_log: List[Dict[str, Any]] = []
        self.log_path = Path("logs/firewall_actions.jsonl")
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

        mode = "DRY-RUN (safe)" if dry_run else "LIVE (real blocks)"
        logger.info(f"FirewallResponder initialized | mode={mode}")

    def should_block(self, decision: Dict[str, Any]) -> bool:
        """Decide whether the threat level justifies a block."""
        level = decision.get("threat_level", "benign")
        confidence = float(decision.get("confidence", 0))
        return level in ("malicious", "critical") and confidence >= 0.80

    def block_ip(self, ip: str, reason: str, decision: Dict[str, Any]) -> bool:
        """
        Block an IP address.
        Returns True if the action was taken (or simulated).
        """
        if not ip or ip in ("0.0.0.0", "127.0.0.1", "::1"):
            return False

        now = datetime.utcnow()
        # Already blocked and still active?
        if ip in self.blocked_ips and self.blocked_ips[ip] > now:
            logger.debug(f"IP {ip} already blocked until {self.blocked_ips[ip]}")
            return True

        action = {
            "timestamp": now.isoformat() + "Z",
            "action": "block",
            "ip": ip,
            "reason": reason,
            "threat_level": decision.get("threat_level"),
            "label": decision.get("label"),
            "confidence": decision.get("confidence"),
            "triggered_stage": decision.get("triggered_stage"),
            "dry_run": self.dry_run,
            "expires_at": (now + self.block_duration).isoformat() + "Z",
        }

        if self.dry_run:
            logger.warning(
                f"[FIREWALL DRY-RUN] Would BLOCK {ip} | "
                f"reason={reason} | level={decision.get('threat_level')} | "
                f"conf={decision.get('confidence'):.2%}"
            )
        else:
            success = self._execute_iptables_block(ip)
            if not success:
                logger.error(f"Failed to block {ip} via iptables")
                return False
            logger.critical(f"[FIREWALL LIVE] BLOCKED {ip} | reason={reason}")

        self.blocked_ips[ip] = now + self.block_duration
        self.action_log.append(action)
        self._persist_action(action)
        return True

    def _execute_iptables_block(self, ip: str) -> bool:
        """Real iptables DROP rule (requires root)."""
        try:
            # IPv4
            cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if result.returncode != 0:
                logger.error(f"iptables error: {result.stderr}")
                return False
            return True
        except FileNotFoundError:
            logger.error("iptables binary not found")
            return False
        except Exception as e:
            logger.error(f"iptables execution failed: {e}")
            return False

    def unblock_ip(self, ip: str) -> bool:
        if ip not in self.blocked_ips:
            return False
        if not self.dry_run:
            try:
                subprocess.run(
                    ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                    capture_output=True, timeout=5
                )
            except Exception:
                pass
        del self.blocked_ips[ip]
        logger.info(f"Unblocked {ip}")
        return True

    def cleanup_expired(self) -> int:
        """Remove expired blocks."""
        now = datetime.utcnow()
        expired = [ip for ip, exp in self.blocked_ips.items() if exp <= now]
        for ip in expired:
            self.unblock_ip(ip)
        return len(expired)

    def handle_decision(self, decision: Dict[str, Any], flow: Dict[str, Any]) -> None:
        """Main entry point called by the pipeline after a detection."""
        if not self.should_block(decision):
            return

        # Prefer source IP of the attacker
        ip = (
            flow.get("src_ip")
            or flow.get("id.orig_h")
            or flow.get("source_ip")
            or "unknown"
        )
        reason = f"{decision.get('label', 'unknown')} via {decision.get('triggered_stage')}"
        self.block_ip(str(ip), reason, decision)

    def _persist_action(self, action: Dict[str, Any]) -> None:
        try:
            with open(self.log_path, "a") as f:
                f.write(json.dumps(action) + "\n")
        except Exception as e:
            logger.error(f"Failed to persist firewall action: {e}")

    def get_blocked_ips(self) -> Dict[str, str]:
        now = datetime.utcnow()
        return {
            ip: exp.isoformat()
            for ip, exp in self.blocked_ips.items()
            if exp > now
        }
