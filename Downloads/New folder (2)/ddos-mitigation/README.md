# DDoS Shield — Real-Time Detection & Mitigation System

A production-grade DDoS detection system powered by **scikit-learn IsolationForest** with a
live cybersecurity dashboard (Chart.js + Leaflet.js + Flask-SocketIO).

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│  Flask Application (app.py)                                 │
│                                                             │
│  before_request ──► TrafficMonitor.record_request()         │
│       │                      │                              │
│       │              IPWindow (sliding window)              │
│       │                      │                              │
│       │              feature extraction                     │
│       │                      │                              │
│       │              MLEngine.predict()  ◄── IsolationForest│
│       │                      │                              │
│       │              hybrid decision                        │
│       │            (rule + ML both fire)                    │
│       │                      │                              │
│  403 Forbidden ◄── blocked?  │                              │
│                               │                              │
│  SocketIO push loop ──────────┘                             │
│       │                                                     │
│       ▼                                                     │
│  dashboard.js (Chart.js + Leaflet.js)                       │
└─────────────────────────────────────────────────────────────┘
```

## Quick Start

### 1. Install dependencies

```bash
cd ddos_detection
python -m venv venv
# Windows:
venv\Scripts\activate
# macOS/Linux:
source venv/bin/activate

pip install -r requirements.txt
```

### 2. (Optional) MaxMind GeoLite2 Database

The world map requires a free MaxMind GeoLite2 database.

1. Create a free account at https://www.maxmind.com/en/geolite2/signup
2. Download **GeoLite2-City.mmdb**
3. Place it at `data/geoip/GeoLite2-City.mmdb`

Without the DB the system runs in stub mode — all geo features show "Unknown" and the map is empty, but detection still works fully.

### 3. Start the server

```bash
python app.py
```

Dashboard: http://localhost:5000

### 4. Run the simulator

In a second terminal (with venv active):

```bash
# Full 3-minute demo (recommended first run):
python simulate.py --scenario full

# Normal traffic only (model warm-up):
python simulate.py --mode normal --duration 60

# All attack patterns sequentially:
python simulate.py --mode attack

# Interleaved normal + attacks:
python simulate.py --mode mixed --duration 120
```

---

## ML Detection Engine

| Feature | Description | Why it matters |
|---|---|---|
| `requests_per_sec` | Rate in current window | Primary flood signal |
| `burst_ratio` | peak_rps / mean_rps | Spiky floods vs. steady HTTP |
| `mean_inter_arrival_ms` | Avg time between requests | Bots fire at regular intervals |
| `payload_size_variance` | Variance of Content-Length | GET floods = uniform tiny; ampl = uniform huge |
| `geo_entropy` | Shannon entropy of country codes | Rotating proxies span many countries |

**Hybrid detection rule**: Auto-block fires only when **both** the rule-based threshold (req/s ≥ 50) **and** the ML anomaly score (confidence ≥ 60%) trigger simultaneously. Either trigger alone marks the IP as *suspicious*.

**Model retraining**: Every 60 seconds (configurable), IsolationForest is rebuilt from scratch on all buffered feature vectors. The model auto-saves to `models_saved/` via joblib and reloads on restart.

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/stats` | Top-100 IP threat table |
| `GET` | `/api/metrics` | Metric card values |
| `GET` | `/api/alerts` | Recent alert log |
| `GET` | `/api/map` | Geo points for heatmap |
| `GET` | `/api/history` | Traffic time-series |
| `POST` | `/api/ingest` | Inject synthetic request (simulator) |
| `POST` | `/api/block` | Block an IP |
| `POST` | `/api/unblock` | Unblock / remove from lists |
| `POST` | `/api/whitelist` | Whitelist an IP |
| `GET/POST` | `/api/settings` | Read/update detection settings |
| `POST` | `/api/ml/retrain` | Force immediate retrain |

---

## Project Structure

```
ddos_detection/
├── app.py                   # Flask app factory, background loops
├── config.py                # All configuration knobs
├── extensions.py            # Shared db + socketio singletons
├── simulate.py              # Multi-pattern traffic simulator
├── requirements.txt
├── models/
│   ├── database.py          # SQLAlchemy ORM (IPRecord, Alert, AccessList, TrafficSnapshot)
│   └── ml_engine.py         # IsolationForest + feature engineering
├── routes/
│   ├── api.py               # REST API blueprint
│   └── dashboard.py         # HTML serve blueprint
├── services/
│   ├── traffic_monitor.py   # Per-IP sliding window + analysis loop
│   ├── geo_service.py       # GeoIP2 geolocation wrapper
│   └── mitigation.py        # Alert creation + list management
├── static/
│   ├── css/dashboard.css    # Dark cybersecurity aesthetic
│   └── js/dashboard.js      # Chart.js + Leaflet + SocketIO client
├── templates/
│   └── dashboard.html       # Single-page dashboard shell
├── data/
│   ├── geoip/               # ← place GeoLite2-City.mmdb here
│   └── ddos.db              # SQLite (auto-created)
└── models_saved/            # joblib model persistence (auto-created)
```

---

## Configuration

All settings can be tuned at runtime via the Settings panel or `POST /api/settings`.
Environment variables override `config.py` defaults:

| Env Var | Default | Description |
|---|---|---|
| `ML_CONTAMINATION` | `0.1` | Expected fraction of anomalies (0.01–0.5) |
| `ML_RETRAIN_INTERVAL` | `60` | Seconds between retrains |
| `ML_MIN_SAMPLES` | `20` | Min samples before model makes predictions |
| `RATE_THRESHOLD_RPS` | `50.0` | Rule-based req/s threshold |
| `ML_SCORE_THRESHOLD` | `60.0` | ML confidence % to trigger |
| `AUTO_BLOCK_ENABLED` | `true` | Enable automatic blocking |
| `TRAFFIC_WINDOW_SEC` | `10` | Sliding window size in seconds |
