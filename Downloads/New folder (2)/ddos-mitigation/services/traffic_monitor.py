"""
Traffic Monitor
===============
In-memory per-IP state machine.  Every request that passes through the
Flask `before_request` hook calls `record_request()`.  The monitor
maintains a sliding window of timestamps and derives all features used
by the ML engine from that window.

Design decisions
----------------
* Pure in-memory (no DB writes on the hot path) — throughput first.
* DB flush happens on a background timer so the dashboard has persistent data.
* collections.deque with maxlen caps memory use per IP.
"""
import time
import threading
import logging
from collections import defaultdict, deque

import numpy as np

from models.ml_engine import extract_features

logger = logging.getLogger(__name__)


class IPWindow:
    """Sliding window of raw request events for one source IP."""

    def __init__(self, maxlen: int, window_sec: int):
        self._window_sec = window_sec
        # Each entry: (timestamp_float, payload_size_int)
        self._events: deque = deque(maxlen=maxlen)
        self._countries: deque = deque(maxlen=50)  # last 50 country lookups

    def add(self, ts: float, payload: int, country: str = "XX"):
        self._events.append((ts, payload))
        self._countries.append(country)

    def prune(self, now: float):
        """Remove events older than the window."""
        cutoff = now - self._window_sec
        while self._events and self._events[0][0] < cutoff:
            self._events.popleft()

    def stats(self, now: float) -> dict:
        """Compute all features for this window snapshot."""
        self.prune(now)
        events = list(self._events)
        n = len(events)

        if n == 0:
            return {
                "rps": 0.0, "peak_rps": 0.0, "mean_rps": 0.0,
                "inter_arrival": [], "payload_sizes": [0],
                "countries": list(self._countries) or ["XX"],
                "total_in_window": 0,
            }

        window = self._window_sec
        rps = n / window

        # Split window into 1-second sub-buckets to measure burst
        timestamps = [e[0] for e in events]
        buckets: dict[int, int] = defaultdict(int)
        for ts in timestamps:
            buckets[int(ts)] += 1
        sub_rpss = list(buckets.values())
        peak_rps = float(max(sub_rpss))
        mean_rps = float(np.mean(sub_rpss))

        # Inter-arrival times in milliseconds
        if len(timestamps) > 1:
            ia_ms = [(timestamps[i] - timestamps[i - 1]) * 1000
                     for i in range(1, len(timestamps))]
        else:
            ia_ms = []

        payload_sizes = [e[1] for e in events]

        return {
            "rps": rps,
            "peak_rps": peak_rps,
            "mean_rps": mean_rps,
            "inter_arrival": ia_ms,
            "payload_sizes": payload_sizes,
            "countries": list(self._countries),
            "total_in_window": n,
        }


class TrafficMonitor:
    """
    Central registry of per-IP windows + detection logic integration.
    Thread-safe via a per-IP lock + a global registry lock.
    """

    def __init__(self, config, ml_engine, geo_service):
        self.config = config
        self.ml = ml_engine
        self.geo = geo_service

        self._lock = threading.RLock()
        # ip → IPWindow
        self._windows: dict[str, IPWindow] = {}
        # ip → latest computed stats dict (written by analysis loop, read by API)
        self._latest_stats: dict[str, dict] = {}
        # ip → total request count (never resets)
        self._total_counts: dict[str, int] = defaultdict(int)
        # In-memory blacklist / whitelist (synced from DB on startup and changes)
        self._blacklist: set[str] = set()
        self._whitelist: set[str] = set()

        # Metrics for the dashboard metric cards
        self.total_requests = 0
        self.blocked_ips: set[str] = set()
        self.threat_ips: set[str] = set()

        self._start_analysis_loop()

    # ── Hot path ────────────────────────────────────────────────────────────

    def record_request(self, ip: str, payload_size: int = 0) -> dict:
        """
        Called for every inbound request.  Returns a dict describing whether
        the request should be blocked, so the Flask hook can respond 403.

        Returns: { "blocked": bool, "whitelisted": bool, "status": str }
        """
        with self._lock:
            self.total_requests += 1
            self._total_counts[ip] += 1

            if ip not in self._windows:
                self._windows[ip] = IPWindow(
                    self.config.MAX_HISTORY_PER_IP,
                    self.config.TRAFFIC_WINDOW_SEC,
                )

            geo = self.geo.lookup(ip)
            self._windows[ip].add(time.time(), payload_size, geo["country_code"])

        if ip in self._blacklist:
            return {"blocked": True, "whitelisted": False, "status": "blocked"}
        if ip in self._whitelist:
            return {"blocked": False, "whitelisted": True, "status": "whitelisted"}

        return {"blocked": False, "whitelisted": False, "status": "normal"}

    # ── Analysis loop ────────────────────────────────────────────────────────

    def _start_analysis_loop(self):
        """Runs the ML scoring + rule evaluation in a background thread."""

        def _loop():
            while True:
                time.sleep(self.config.PUSH_INTERVAL_SEC)
                try:
                    self._analyse_all()
                except Exception as exc:
                    logger.error("Analysis loop error: %s", exc)

        t = threading.Thread(target=_loop, daemon=True, name="analysis")
        t.start()

    def _analyse_all(self):
        now = time.time()
        with self._lock:
            ips = list(self._windows.keys())

        for ip in ips:
            with self._lock:
                if ip not in self._windows:
                    continue
                stats = self._windows[ip].stats(now)
                total = self._total_counts[ip]

            # Build feature vector and score it
            features = extract_features(stats)
            raw_score, confidence = self.ml.predict(features)

            # Buffer this sample for the next retrain cycle
            self.ml.add_sample(features)

            geo = self.geo.lookup(ip)

            result = {
                "ip": ip,
                "rps": stats["rps"],
                "peak_rps": stats["peak_rps"],
                "total_requests": total,
                "ml_score": raw_score,
                "ml_confidence": confidence,
                "geo": geo,
                "features": features,
                "status": self._classify(ip, stats["rps"], confidence),
            }

            with self._lock:
                self._latest_stats[ip] = result
                if result["status"] == "blocked":
                    self.blocked_ips.add(ip)
                    self.threat_ips.discard(ip)
                elif result["status"] == "suspicious":
                    self.threat_ips.add(ip)
                    self.blocked_ips.discard(ip)
                else:
                    self.threat_ips.discard(ip)

    def _classify(self, ip: str, rps: float, confidence: float) -> str:
        """
        Hybrid decision:
        - Whitelist → always normal
        - Blacklist → always blocked
        - Rule trigger (rps > threshold) AND ML trigger (confidence > threshold)
          → blocked (when auto-block is on)
        - Only one trigger → suspicious
        - Neither → normal
        """
        if ip in self._whitelist:
            return "whitelisted"
        if ip in self._blacklist:
            return "blocked"

        rule_fired = rps >= self.config.RATE_THRESHOLD_RPS
        ml_fired = confidence >= self.config.ML_SCORE_THRESHOLD

        if rule_fired and ml_fired and self.config.AUTO_BLOCK_ENABLED:
            self._blacklist.add(ip)
            return "blocked"
        if rule_fired or ml_fired:
            return "suspicious"
        return "normal"

    # ── Accessors used by API / SocketIO push ────────────────────────────────

    def get_all_stats(self) -> list[dict]:
        with self._lock:
            return list(self._latest_stats.values())

    def get_ip_stats(self, ip: str) -> dict | None:
        with self._lock:
            return self._latest_stats.get(ip)

    def get_metrics(self) -> dict:
        with self._lock:
            return {
                "total_requests": self.total_requests,
                "blocked_count": len(self.blocked_ips),
                "threat_count": len(self.threat_ips),
                "active_ips": len(self._windows),
                "model_ready": self.ml.is_ready,
                "sample_buffer": self.ml.sample_count,
            }

    def get_map_data(self) -> list[dict]:
        """Return {lat, lon, ip, status, rps} for the Leaflet heatmap."""
        with self._lock:
            result = []
            for stats in self._latest_stats.values():
                geo = stats.get("geo", {})
                if geo.get("latitude") == 0.0 and geo.get("longitude") == 0.0:
                    continue
                result.append({
                    "lat": geo["latitude"],
                    "lon": geo["longitude"],
                    "ip": stats["ip"],
                    "status": stats["status"],
                    "rps": stats["rps"],
                })
            return result

    # ── List management ──────────────────────────────────────────────────────

    def add_to_blacklist(self, ip: str):
        with self._lock:
            self._blacklist.add(ip)
            self._whitelist.discard(ip)
            if ip in self._latest_stats:
                self._latest_stats[ip]["status"] = "blocked"
            self.blocked_ips.add(ip)
            self.threat_ips.discard(ip)

    def add_to_whitelist(self, ip: str):
        with self._lock:
            self._whitelist.add(ip)
            self._blacklist.discard(ip)
            if ip in self._latest_stats:
                self._latest_stats[ip]["status"] = "whitelisted"
            self.blocked_ips.discard(ip)
            self.threat_ips.discard(ip)

    def remove_from_lists(self, ip: str):
        with self._lock:
            self._blacklist.discard(ip)
            self._whitelist.discard(ip)
            self.blocked_ips.discard(ip)

    def sync_lists(self, whitelist: list[str], blacklist: list[str]):
        """Rebuild in-memory lists from DB on startup or after bulk changes."""
        with self._lock:
            self._whitelist = set(whitelist)
            self._blacklist = set(blacklist)
            self.blocked_ips = set(blacklist)
