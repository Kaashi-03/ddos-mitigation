"""
Central configuration for the DDoS Detection System.
All tuneable knobs live here — no magic numbers in business logic.
"""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


class Config:
    # ── Flask ──────────────────────────────────────────────────────────────
    SECRET_KEY = os.getenv("SECRET_KEY", "ddos-detection-secret-2024")
    DEBUG = os.getenv("DEBUG", "false").lower() == "true"

    # ── Database ───────────────────────────────────────────────────────────
    SQLALCHEMY_DATABASE_URI = f"sqlite:///{os.path.join(BASE_DIR, 'data', 'ddos.db')}"
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # ── ML Engine ──────────────────────────────────────────────────────────
    # IsolationForest contamination: expected fraction of anomalies (0.01–0.5)
    ML_CONTAMINATION = float(os.getenv("ML_CONTAMINATION", "0.1"))
    # Retrain every N seconds using buffered traffic windows
    ML_RETRAIN_INTERVAL = int(os.getenv("ML_RETRAIN_INTERVAL", "60"))
    # Minimum samples required before the model will make predictions
    ML_MIN_SAMPLES = int(os.getenv("ML_MIN_SAMPLES", "20"))
    # Saved model path (joblib)
    ML_MODEL_PATH = os.path.join(BASE_DIR, "models_saved", "isolation_forest.joblib")
    ML_SCALER_PATH = os.path.join(BASE_DIR, "models_saved", "scaler.joblib")

    # ── Detection thresholds ───────────────────────────────────────────────
    # Requests/sec above this triggers a rule-based alert regardless of ML
    RATE_THRESHOLD_RPS = float(os.getenv("RATE_THRESHOLD_RPS", "50.0"))
    # ML anomaly score below this (more negative = more anomalous in IF) triggers alert
    # Mapped to 0-100 confidence; auto-block fires when BOTH rule + ML fire
    ML_SCORE_THRESHOLD = float(os.getenv("ML_SCORE_THRESHOLD", "60.0"))  # percent
    # Auto-block enabled by default; can be toggled at runtime via the dashboard
    AUTO_BLOCK_ENABLED = os.getenv("AUTO_BLOCK_ENABLED", "true").lower() == "true"

    # ── Traffic monitoring ─────────────────────────────────────────────────
    # Rolling window (seconds) for per-IP rate calculations
    TRAFFIC_WINDOW_SEC = int(os.getenv("TRAFFIC_WINDOW_SEC", "10"))
    # Max per-IP history entries kept in memory (ring buffer size)
    MAX_HISTORY_PER_IP = int(os.getenv("MAX_HISTORY_PER_IP", "200"))
    # Dashboard push interval (seconds) via SocketIO
    PUSH_INTERVAL_SEC = float(os.getenv("PUSH_INTERVAL_SEC", "1.0"))

    # ── Geolocation ────────────────────────────────────────────────────────
    GEOIP_DB_PATH = os.path.join(BASE_DIR, "data", "geoip", "GeoLite2-City.mmdb")
    # Fall back gracefully when DB is absent (dev / CI environments)
    GEOIP_ENABLED = os.path.exists(os.path.join(BASE_DIR, "data", "geoip", "GeoLite2-City.mmdb"))

    # ── Whitelist / Blacklist seeds ────────────────────────────────────────
    # These are overridden by the DB at runtime; listed here for first-boot defaults
    DEFAULT_WHITELIST = ["127.0.0.1", "::1"]
    DEFAULT_BLACKLIST: list = []
