"""
SQLAlchemy ORM models.
All persistent state (IP records, alerts, list management) lives here.
"""
from datetime import datetime
from extensions import db


class IPRecord(db.Model):
    """One row per unique source IP — aggregated stats + current classification."""
    __tablename__ = "ip_records"

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), unique=True, nullable=False, index=True)

    # Geo fields populated on first sight
    country = db.Column(db.String(64), default="Unknown")
    country_code = db.Column(db.String(4), default="XX")
    city = db.Column(db.String(64), default="")
    latitude = db.Column(db.Float, default=0.0)
    longitude = db.Column(db.Float, default=0.0)

    # Rolling counters updated in memory and flushed periodically
    total_requests = db.Column(db.Integer, default=0)
    requests_per_sec = db.Column(db.Float, default=0.0)

    # ML output — updated every detection cycle
    # anomaly_score: raw IsolationForest decision_function value (higher = more normal)
    anomaly_score = db.Column(db.Float, default=0.0)
    # confidence: 0–100, derived from anomaly_score (how certain the model is it's an attack)
    ml_confidence = db.Column(db.Float, default=0.0)

    # Classification: "normal" | "suspicious" | "blocked" | "whitelisted"
    status = db.Column(db.String(20), default="normal")

    first_seen = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self):
        return {
            "ip": self.ip_address,
            "country": self.country,
            "country_code": self.country_code,
            "city": self.city,
            "lat": self.latitude,
            "lon": self.longitude,
            "total_requests": self.total_requests,
            "rps": round(self.requests_per_sec, 2),
            "anomaly_score": round(self.anomaly_score, 4),
            "ml_confidence": round(self.ml_confidence, 1),
            "status": self.status,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }


class Alert(db.Model):
    """Security alert log — one row per detection event."""
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    ip_address = db.Column(db.String(45), nullable=False)
    severity = db.Column(db.String(10), default="low")   # low | medium | critical
    alert_type = db.Column(db.String(50))                # rate_limit | ml_anomaly | hybrid
    message = db.Column(db.Text)
    ml_confidence = db.Column(db.Float, default=0.0)
    rps = db.Column(db.Float, default=0.0)
    action_taken = db.Column(db.String(30), default="none")  # none | flagged | blocked

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "ip": self.ip_address,
            "severity": self.severity,
            "type": self.alert_type,
            "message": self.message,
            "ml_confidence": round(self.ml_confidence, 1),
            "rps": round(self.rps, 2),
            "action": self.action_taken,
        }


class AccessList(db.Model):
    """Managed whitelist and blacklist entries."""
    __tablename__ = "access_list"

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), unique=True, nullable=False, index=True)
    list_type = db.Column(db.String(10), nullable=False)   # "white" | "black"
    reason = db.Column(db.String(255), default="")
    added_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "ip": self.ip_address,
            "list": self.list_type,
            "reason": self.reason,
            "added_at": self.added_at.isoformat(),
        }


class TrafficSnapshot(db.Model):
    """
    Coarse-grained time-series snapshots used for the Chart.js graph.
    Written every push interval; older than 10 minutes is pruned.
    """
    __tablename__ = "traffic_snapshots"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    total_rps = db.Column(db.Float, default=0.0)     # aggregate requests/sec
    blocked_count = db.Column(db.Integer, default=0)
    threat_count = db.Column(db.Integer, default=0)
    active_ips = db.Column(db.Integer, default=0)

    def to_dict(self):
        return {
            "ts": self.timestamp.isoformat(),
            "rps": round(self.total_rps, 2),
            "blocked": self.blocked_count,
            "threats": self.threat_count,
            "active_ips": self.active_ips,
        }
