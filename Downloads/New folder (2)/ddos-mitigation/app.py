"""
DDoS Detection System — Application Entry Point
================================================
Wires together Flask, SQLAlchemy, Flask-SocketIO, and all services.
The SocketIO push loop runs in a background greenlet (eventlet) and
broadcasts live data to every connected dashboard client every second.
"""
import os
import time
import logging
import threading
from datetime import datetime, timedelta

import eventlet
eventlet.monkey_patch()  # must happen before any other network imports

from flask import Flask, request, jsonify

from config import Config
from extensions import db, socketio
from models.database import Alert, IPRecord, TrafficSnapshot
from models.ml_engine import MLEngine
from services.geo_service import GeoService
from services.traffic_monitor import TrafficMonitor
from services.mitigation import MitigationService
from routes.api import api_bp
from routes.dashboard import dash_bp

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


def create_app(config_class=Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_class)

    # ── Extensions ────────────────────────────────────────────────────────
    db.init_app(app)
    socketio.init_app(
        app,
        async_mode="eventlet",
        cors_allowed_origins="*",
        logger=False,
        engineio_logger=False,
    )

    # ── Services (singletons attached to app.extensions) ─────────────────
    ml_engine = MLEngine(config_class)
    geo_service = GeoService(config_class)
    monitor = TrafficMonitor(config_class, ml_engine, geo_service)
    mitigation = MitigationService(config_class, monitor)

    app.extensions["ml_engine"] = ml_engine
    app.extensions["geo_service"] = geo_service
    app.extensions["monitor"] = monitor
    app.extensions["mitigation"] = mitigation

    # ── DB init ───────────────────────────────────────────────────────────
    with app.app_context():
        os.makedirs(os.path.join(os.path.dirname(__file__), "data"), exist_ok=True)
        db.create_all()
        _seed_defaults(app, mitigation)

    # ── Blueprints ────────────────────────────────────────────────────────
    app.register_blueprint(dash_bp)
    app.register_blueprint(api_bp)

    # ── Before-request hook: record every non-API request ─────────────────
    @app.before_request
    def intercept():
        # Don't track requests to /api/ingest — the simulator calls that
        # endpoint explicitly with a custom IP header, so double-counting
        # would skew the monitor's own traffic stats.
        if request.path.startswith("/api/"):
            return None
        ip = (
            request.headers.get("X-Forwarded-For", request.remote_addr)
            .split(",")[0]
            .strip()
        )
        payload = int(request.headers.get("Content-Length", 0) or 0)
        decision = monitor.record_request(ip, payload)
        if decision["blocked"]:
            return jsonify({"error": "Forbidden — IP blocked"}), 403

    # ── Background loops ──────────────────────────────────────────────────
    _start_push_loop(app, monitor)
    _start_db_flush_loop(app, monitor, mitigation)
    _start_alert_detector(app, monitor, mitigation)

    return app


# ── SocketIO events ──────────────────────────────────────────────────────────

@socketio.on("connect")
def on_connect():
    logger.info("Dashboard client connected: %s", request.sid)


@socketio.on("disconnect")
def on_disconnect():
    logger.info("Dashboard client disconnected: %s", request.sid)


# ── Background greenlets ─────────────────────────────────────────────────────

def _start_push_loop(app: Flask, monitor: TrafficMonitor):
    """
    Pushes a 'dashboard_update' event to all SocketIO clients every second.
    Contains metrics, top threats, and map data needed for the live UI.
    """
    def _loop():
        while True:
            eventlet.sleep(1.0)
            with app.app_context():
                try:
                    all_stats = monitor.get_all_stats()
                    metrics = monitor.get_metrics()

                    # Top 20 IPs for the threat table (sorted: blocked → suspicious → rps)
                    def sort_key(s):
                        order = {"blocked": 0, "suspicious": 1, "whitelisted": 2, "normal": 3}
                        return (order.get(s["status"], 9), -s["rps"])
                    top_ips = sorted(all_stats, key=sort_key)[:20]

                    # Enrich with geo flag
                    for s in top_ips:
                        geo = s.get("geo", {})
                        s["flag"] = geo.get("flag", "🏳")
                        s["country"] = geo.get("country", "Unknown")

                    payload = {
                        "metrics": metrics,
                        "top_ips": top_ips,
                        "map_data": monitor.get_map_data(),
                        "ts": datetime.utcnow().isoformat(),
                    }
                    socketio.emit("dashboard_update", payload)
                except Exception as exc:
                    logger.error("Push loop error: %s", exc)

    socketio.start_background_task(_loop)


def _start_db_flush_loop(app: Flask, monitor: TrafficMonitor, mitigation: MitigationService):
    """
    Every 5 seconds, flush in-memory IP stats to SQLite and write a TrafficSnapshot.
    Runs in a daemon thread (not a greenlet) to avoid blocking the eventlet loop.
    """
    def _loop():
        while True:
            time.sleep(5)
            with app.app_context():
                try:
                    all_stats = monitor.get_all_stats()
                    for stats in all_stats:
                        mitigation.upsert_ip_record(stats)

                    m = monitor.get_metrics()
                    snap = TrafficSnapshot(
                        total_rps=sum(s["rps"] for s in all_stats),
                        blocked_count=m["blocked_count"],
                        threat_count=m["threat_count"],
                        active_ips=m["active_ips"],
                    )
                    db.session.add(snap)
                    db.session.commit()

                    # Prune snapshots older than 30 minutes
                    cutoff = datetime.utcnow() - timedelta(minutes=30)
                    TrafficSnapshot.query.filter(TrafficSnapshot.timestamp < cutoff).delete()
                    db.session.commit()
                except Exception as exc:
                    logger.error("DB flush error: %s", exc)
                    db.session.rollback()

    t = threading.Thread(target=_loop, daemon=True, name="db-flush")
    t.start()


def _start_alert_detector(app: Flask, monitor: TrafficMonitor, mitigation: MitigationService):
    """
    Scans for newly suspicious/blocked IPs every 2 seconds and writes Alert rows.
    Keeps a seen-set to avoid duplicate alerts for the same event.
    """
    alerted: set[tuple] = set()  # (ip, status) pairs already alerted

    def _loop():
        while True:
            time.sleep(2)
            with app.app_context():
                try:
                    for stats in monitor.get_all_stats():
                        ip = stats["ip"]
                        status = stats["status"]
                        key = (ip, status)

                        if status in ("blocked", "suspicious") and key not in alerted:
                            alerted.add(key)
                            alert_type = (
                                "hybrid" if status == "blocked"
                                else ("rate_limit" if stats["rps"] >= monitor.config.RATE_THRESHOLD_RPS
                                      else "ml_anomaly")
                            )
                            alert = mitigation.create_alert(
                                ip=ip,
                                alert_type=alert_type,
                                rps=stats["rps"],
                                confidence=stats["ml_confidence"],
                                action="blocked" if status == "blocked" else "flagged",
                            )
                            # Push alert to dashboard in real-time
                            socketio.emit("new_alert", alert.to_dict())

                        # Clear stale alert keys when IP returns to normal
                        if status == "normal":
                            alerted.discard((ip, "suspicious"))
                            alerted.discard((ip, "blocked"))
                except Exception as exc:
                    logger.error("Alert detector error: %s", exc)
                    db.session.rollback()

    t = threading.Thread(target=_loop, daemon=True, name="alert-detector")
    t.start()


def _seed_defaults(app: Flask, mitigation: MitigationService):
    """Populate whitelist / blacklist from config defaults if the DB is empty."""
    from models.database import AccessList
    if AccessList.query.count() == 0:
        for ip in app.config["DEFAULT_WHITELIST"]:
            mitigation.whitelist_ip(ip, "System default")
        for ip in app.config["DEFAULT_BLACKLIST"]:
            mitigation.block_ip(ip, "System default")
    else:
        # DB has entries — restore them into the monitor's in-memory sets
        mitigation.load_lists_into_monitor()


# ── Entry point ───────────────────────────────────────────────────────────────

app = create_app()

if __name__ == "__main__":
    logger.info("Starting DDoS Detection System on http://0.0.0.0:5000")
    socketio.run(app, host="0.0.0.0", port=5000, debug=False)
