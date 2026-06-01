"""
Mitigation Service
==================
Bridges TrafficMonitor decisions to the database and alert log.
Also owns the logic for generating Alert records with correct severity.
"""
import logging
from datetime import datetime, timedelta

from extensions import db
from models.database import Alert, IPRecord, AccessList

logger = logging.getLogger(__name__)


class MitigationService:
    def __init__(self, config, monitor):
        self.config = config
        self.monitor = monitor

    # ── Alert creation ───────────────────────────────────────────────────────

    def create_alert(
        self,
        ip: str,
        alert_type: str,
        rps: float,
        confidence: float,
        action: str = "none",
    ) -> Alert:
        severity = self._severity(rps, confidence, action)
        msg = self._message(alert_type, ip, rps, confidence, action)

        alert = Alert(
            ip_address=ip,
            severity=severity,
            alert_type=alert_type,
            message=msg,
            ml_confidence=confidence,
            rps=rps,
            action_taken=action,
        )
        db.session.add(alert)
        db.session.commit()
        return alert

    # ── IP record sync ───────────────────────────────────────────────────────

    def upsert_ip_record(self, stats: dict):
        """
        Keep the IPRecord table in sync with the in-memory monitor stats.
        Called by the background flush loop in app.py.
        """
        ip = stats["ip"]
        geo = stats.get("geo", {})

        record = IPRecord.query.filter_by(ip_address=ip).first()
        if record is None:
            record = IPRecord(ip_address=ip)
            db.session.add(record)

        record.country = geo.get("country", "Unknown")
        record.country_code = geo.get("country_code", "XX")
        record.city = geo.get("city", "")
        record.latitude = geo.get("latitude", 0.0)
        record.longitude = geo.get("longitude", 0.0)
        record.total_requests = stats.get("total_requests", 0)
        record.requests_per_sec = stats.get("rps", 0.0)
        record.anomaly_score = stats.get("ml_score", 0.0)
        record.ml_confidence = stats.get("ml_confidence", 0.0)
        record.status = stats.get("status", "normal")
        record.last_seen = datetime.utcnow()

        db.session.commit()

    # ── List management ──────────────────────────────────────────────────────

    def block_ip(self, ip: str, reason: str = "Manual block") -> dict:
        self._upsert_access_list(ip, "black", reason)
        self.monitor.add_to_blacklist(ip)
        self.create_alert(ip, "manual_block", 0, 0, action="blocked")
        return {"success": True, "action": "blocked", "ip": ip}

    def unblock_ip(self, ip: str) -> dict:
        self._remove_access_list(ip)
        self.monitor.remove_from_lists(ip)
        return {"success": True, "action": "unblocked", "ip": ip}

    def whitelist_ip(self, ip: str, reason: str = "Manual whitelist") -> dict:
        self._upsert_access_list(ip, "white", reason)
        self.monitor.add_to_whitelist(ip)
        return {"success": True, "action": "whitelisted", "ip": ip}

    def get_access_list(self) -> list[dict]:
        entries = AccessList.query.order_by(AccessList.added_at.desc()).all()
        return [e.to_dict() for e in entries]

    def load_lists_into_monitor(self):
        """Called at startup to restore persistent list state into the monitor."""
        whites = [e.ip_address for e in AccessList.query.filter_by(list_type="white").all()]
        blacks = [e.ip_address for e in AccessList.query.filter_by(list_type="black").all()]
        self.monitor.sync_lists(whites, blacks)
        logger.info("Access lists loaded: %d whitelist, %d blacklist", len(whites), len(blacks))

    # ── Severity heuristic ───────────────────────────────────────────────────

    @staticmethod
    def _severity(rps: float, confidence: float, action: str) -> str:
        if action == "blocked" or (rps >= 100 and confidence >= 80):
            return "critical"
        if rps >= 50 or confidence >= 60:
            return "medium"
        return "low"

    @staticmethod
    def _message(alert_type, ip, rps, confidence, action) -> str:
        parts = [f"IP {ip}"]
        if rps:
            parts.append(f"{rps:.1f} req/s")
        if confidence:
            parts.append(f"ML confidence {confidence:.1f}%")
        if action != "none":
            parts.append(f"→ {action}")
        return " | ".join(parts)

    # ── Helpers ──────────────────────────────────────────────────────────────

    def _upsert_access_list(self, ip: str, list_type: str, reason: str):
        entry = AccessList.query.filter_by(ip_address=ip).first()
        if entry:
            entry.list_type = list_type
            entry.reason = reason
        else:
            entry = AccessList(ip_address=ip, list_type=list_type, reason=reason)
            db.session.add(entry)
        db.session.commit()

    def _remove_access_list(self, ip: str):
        AccessList.query.filter_by(ip_address=ip).delete()
        db.session.commit()

    def prune_old_alerts(self, hours: int = 24):
        """Housekeeping: remove alerts older than `hours`. Called periodically."""
        cutoff = datetime.utcnow() - timedelta(hours=hours)
        deleted = Alert.query.filter(Alert.timestamp < cutoff).delete()
        db.session.commit()
        if deleted:
            logger.info("Pruned %d old alerts", deleted)
