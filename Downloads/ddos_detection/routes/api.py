"""
REST API Blueprint
==================
All JSON endpoints consumed by the dashboard JS and the simulator.
"""
import time
import logging
from flask import Blueprint, request, jsonify, current_app

logger = logging.getLogger(__name__)
api_bp = Blueprint("api", __name__, url_prefix="/api")


def _monitor():
    return current_app.extensions["monitor"]

def _mitigation():
    return current_app.extensions["mitigation"]

def _ml():
    return current_app.extensions["ml_engine"]

def _config():
    return current_app.config


# ── Traffic ingestion (used by simulate.py) ──────────────────────────────────

@api_bp.route("/ingest", methods=["POST"])
def ingest():
    """
    Accept a synthetic request event from the simulator.
    Body: { "ip": str, "payload_size": int }
    """
    data = request.get_json(force=True, silent=True) or {}
    ip = data.get("ip", request.remote_addr)
    payload = int(data.get("payload_size", 0))
    result = _monitor().record_request(ip, payload)
    return jsonify({"status": "ok", "decision": result})


# ── Dashboard data endpoints ─────────────────────────────────────────────────

@api_bp.route("/stats")
def stats():
    """Full IP stats table for the threat table widget."""
    all_stats = _monitor().get_all_stats()
    # Sort: blocked first, then suspicious, then by rps desc
    def sort_key(s):
        order = {"blocked": 0, "suspicious": 1, "whitelisted": 2, "normal": 3}
        return (order.get(s["status"], 9), -s["rps"])
    all_stats.sort(key=sort_key)
    return jsonify(all_stats[:100])  # cap at 100 rows for the UI


@api_bp.route("/metrics")
def metrics():
    """Metric card values."""
    return jsonify(_monitor().get_metrics())


@api_bp.route("/alerts")
def alerts():
    """Recent alert feed."""
    from models.database import Alert
    limit = int(request.args.get("limit", 50))
    rows = Alert.query.order_by(Alert.timestamp.desc()).limit(limit).all()
    return jsonify([r.to_dict() for r in rows])


@api_bp.route("/map")
def map_data():
    """Geo points for the Leaflet heatmap."""
    return jsonify(_monitor().get_map_data())


@api_bp.route("/history")
def history():
    """Traffic time-series for the Chart.js graph (last N minutes)."""
    from models.database import TrafficSnapshot
    minutes = int(request.args.get("minutes", 10))
    from datetime import datetime, timedelta
    cutoff = datetime.utcnow() - timedelta(minutes=minutes)
    rows = (
        TrafficSnapshot.query
        .filter(TrafficSnapshot.timestamp >= cutoff)
        .order_by(TrafficSnapshot.timestamp.asc())
        .all()
    )
    return jsonify([r.to_dict() for r in rows])


# ── Mitigation actions ───────────────────────────────────────────────────────

@api_bp.route("/block", methods=["POST"])
def block():
    data = request.get_json(force=True, silent=True) or {}
    ip = data.get("ip")
    reason = data.get("reason", "Manual block from dashboard")
    if not ip:
        return jsonify({"error": "ip required"}), 400
    result = _mitigation().block_ip(ip, reason)
    logger.info("Manual block: %s", ip)
    return jsonify(result)


@api_bp.route("/unblock", methods=["POST"])
def unblock():
    data = request.get_json(force=True, silent=True) or {}
    ip = data.get("ip")
    if not ip:
        return jsonify({"error": "ip required"}), 400
    result = _mitigation().unblock_ip(ip)
    return jsonify(result)


@api_bp.route("/whitelist", methods=["POST"])
def whitelist():
    data = request.get_json(force=True, silent=True) or {}
    ip = data.get("ip")
    reason = data.get("reason", "Manual whitelist from dashboard")
    if not ip:
        return jsonify({"error": "ip required"}), 400
    result = _mitigation().whitelist_ip(ip, reason)
    return jsonify(result)


@api_bp.route("/access-list")
def access_list():
    return jsonify(_mitigation().get_access_list())


# ── ML / Settings ────────────────────────────────────────────────────────────

@api_bp.route("/ml/retrain", methods=["POST"])
def ml_retrain():
    """Trigger an immediate model retrain."""
    _ml().retrain()
    return jsonify({"status": "retrained", "ready": _ml().is_ready})


@api_bp.route("/settings", methods=["GET", "POST"])
def settings():
    cfg = current_app.config
    if request.method == "GET":
        return jsonify({
            "ml_contamination": cfg["ML_CONTAMINATION"],
            "rate_threshold_rps": cfg["RATE_THRESHOLD_RPS"],
            "ml_score_threshold": cfg["ML_SCORE_THRESHOLD"],
            "auto_block_enabled": cfg["AUTO_BLOCK_ENABLED"],
            "retrain_interval": cfg["ML_RETRAIN_INTERVAL"],
            "traffic_window_sec": cfg["TRAFFIC_WINDOW_SEC"],
        })

    data = request.get_json(force=True, silent=True) or {}

    # Allow runtime updates to key settings — no restart required
    if "auto_block_enabled" in data:
        cfg["AUTO_BLOCK_ENABLED"] = bool(data["auto_block_enabled"])
        _monitor().config.AUTO_BLOCK_ENABLED = cfg["AUTO_BLOCK_ENABLED"]

    if "rate_threshold_rps" in data:
        val = float(data["rate_threshold_rps"])
        cfg["RATE_THRESHOLD_RPS"] = val
        _monitor().config.RATE_THRESHOLD_RPS = val

    if "ml_score_threshold" in data:
        val = float(data["ml_score_threshold"])
        cfg["ML_SCORE_THRESHOLD"] = val
        _monitor().config.ML_SCORE_THRESHOLD = val

    if "ml_contamination" in data:
        val = float(data["ml_contamination"])
        cfg["ML_CONTAMINATION"] = val
        _ml().model.set_params(contamination=val)

    return jsonify({"status": "updated"})
