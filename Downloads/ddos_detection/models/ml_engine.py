"""
ML Detection Engine
===================
Uses scikit-learn IsolationForest for unsupervised anomaly detection.

Why IsolationForest?
  - No labelled attack data required — purely unsupervised
  - Handles high-dimensional, skewed traffic feature distributions well
  - decision_function() gives a continuous score we can map to a 0–100 confidence

Feature vector per IP (5 dimensions):
  [0] requests_per_sec      — primary rate signal
  [1] burst_ratio           — peak_rps / mean_rps over the window
  [2] mean_inter_arrival_ms — avg milliseconds between consecutive requests
  [3] payload_size_variance — variance of request Content-Length (if present)
  [4] geo_entropy           — Shannon entropy across distinct countries for this IP
                              (single-country bots score 0; rotating proxies score high)
"""
import os
import time
import threading
import logging
import numpy as np
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger(__name__)


class MLEngine:
    def __init__(self, config):
        self.config = config
        self.lock = threading.RLock()

        # IsolationForest — contamination controls the decision boundary sensitivity
        self.model = IsolationForest(
            n_estimators=100,
            contamination=config.ML_CONTAMINATION,
            random_state=42,
            warm_start=False,   # we rebuild from scratch on each retrain cycle
        )
        # StandardScaler normalises features so RPS (large) doesn't dominate entropy (small)
        self.scaler = StandardScaler()

        # Buffer: list of feature vectors accumulated since last retrain
        self._sample_buffer: list[list[float]] = []
        # Flag: True once the model has been fitted at least once
        self._fitted = False
        # Raw score boundaries learned from training data — used for confidence mapping
        self._score_min = -0.5
        self._score_max = 0.5

        self._load_model()
        self._start_retrain_timer()

    # ── Public API ──────────────────────────────────────────────────────────

    def add_sample(self, features: list[float]):
        """Buffer a feature vector for the next retrain cycle."""
        with self.lock:
            self._sample_buffer.append(features)
            # Cap buffer to avoid unbounded memory growth between retrains
            if len(self._sample_buffer) > 5000:
                self._sample_buffer = self._sample_buffer[-5000:]

    def predict(self, features: list[float]) -> tuple[float, float]:
        """
        Score a single IP's feature vector.

        Returns
        -------
        (raw_score, confidence_pct)
          raw_score   : IsolationForest decision_function value (more negative = more anomalous)
          confidence  : 0–100 where 100 means "model is certain this is an attack"
        """
        with self.lock:
            if not self._fitted:
                # Not enough data yet — return neutral score
                return (0.0, 0.0)

            x = np.array(features, dtype=float).reshape(1, -1)
            try:
                x_scaled = self.scaler.transform(x)
                raw = float(self.model.decision_function(x_scaled)[0])
                confidence = self._score_to_confidence(raw)
                return (raw, confidence)
            except Exception as exc:
                logger.warning("ML predict error: %s", exc)
                return (0.0, 0.0)

    def retrain(self, additional_samples: list[list[float]] | None = None):
        """
        Rebuild the IsolationForest on all buffered samples.
        Called on a timer and can be triggered manually from the API.
        """
        with self.lock:
            if additional_samples:
                self._sample_buffer.extend(additional_samples)

            if len(self._sample_buffer) < self.config.ML_MIN_SAMPLES:
                logger.info(
                    "ML retrain skipped — only %d samples (need %d)",
                    len(self._sample_buffer),
                    self.config.ML_MIN_SAMPLES,
                )
                return

            X = np.array(self._sample_buffer, dtype=float)

            # Fit scaler first so all features are on the same scale
            self.scaler.fit(X)
            X_scaled = self.scaler.transform(X)

            # Refit IsolationForest from scratch (warm_start=False ensures clean trees)
            self.model.set_params(contamination=self.config.ML_CONTAMINATION)
            self.model.fit(X_scaled)
            self._fitted = True

            # Learn score bounds so we can map to a meaningful confidence percentage
            scores = self.model.decision_function(X_scaled)
            self._score_min = float(np.percentile(scores, 5))
            self._score_max = float(np.percentile(scores, 95))

            self._save_model()
            logger.info(
                "ML model retrained on %d samples (score range [%.3f, %.3f])",
                len(X),
                self._score_min,
                self._score_max,
            )

    @property
    def is_ready(self) -> bool:
        return self._fitted

    @property
    def sample_count(self) -> int:
        with self.lock:
            return len(self._sample_buffer)

    # ── Score → Confidence mapping ──────────────────────────────────────────

    def _score_to_confidence(self, raw_score: float) -> float:
        """
        Map the IsolationForest decision_function score to a 0–100 threat confidence.

        IsolationForest convention:
          - Positive scores  → normal (inlier)
          - Negative scores  → anomalous (outlier)

        We invert and normalise so that confidence=100 means "definitely an attack".
        """
        # Clamp to known range
        clamped = max(self._score_min, min(self._score_max, raw_score))
        # Invert: lower raw score → higher threat confidence
        normalised = (self._score_max - clamped) / max(
            self._score_max - self._score_min, 1e-6
        )
        return round(normalised * 100.0, 2)

    # ── Persistence ─────────────────────────────────────────────────────────

    def _save_model(self):
        try:
            os.makedirs(os.path.dirname(self.config.ML_MODEL_PATH), exist_ok=True)
            joblib.dump(self.model, self.config.ML_MODEL_PATH)
            joblib.dump(self.scaler, self.config.ML_SCALER_PATH)
            # Also persist score bounds alongside the model
            meta = {
                "score_min": self._score_min,
                "score_max": self._score_max,
                "fitted": self._fitted,
            }
            joblib.dump(meta, self.config.ML_MODEL_PATH + ".meta")
        except Exception as exc:
            logger.error("Failed to save ML model: %s", exc)

    def _load_model(self):
        try:
            if os.path.exists(self.config.ML_MODEL_PATH):
                self.model = joblib.load(self.config.ML_MODEL_PATH)
                self.scaler = joblib.load(self.config.ML_SCALER_PATH)
                meta = joblib.load(self.config.ML_MODEL_PATH + ".meta")
                self._score_min = meta["score_min"]
                self._score_max = meta["score_max"]
                self._fitted = meta["fitted"]
                logger.info("ML model loaded from disk (fitted=%s)", self._fitted)
        except Exception as exc:
            logger.warning("Could not load saved ML model: %s", exc)

    # ── Background retrain timer ────────────────────────────────────────────

    def _start_retrain_timer(self):
        def _loop():
            while True:
                time.sleep(self.config.ML_RETRAIN_INTERVAL)
                try:
                    self.retrain()
                except Exception as exc:
                    logger.error("Retrain loop error: %s", exc)

        t = threading.Thread(target=_loop, daemon=True, name="ml-retrain")
        t.start()


# ── Feature engineering helpers ─────────────────────────────────────────────

def extract_features(ip_stats: dict) -> list[float]:
    """
    Build the 5-dimensional feature vector from the per-IP stats dict
    produced by TrafficMonitor.

    This is the single source of truth for what goes into the model —
    both training samples and inference inputs must call this function.

    Parameters
    ----------
    ip_stats : dict with keys:
        rps            float   requests per second in the current window
        peak_rps       float   maximum rps observed in any sub-window
        mean_rps       float   mean rps across sub-windows
        inter_arrival  list    milliseconds between consecutive requests
        payload_sizes  list    Content-Length values (0 if absent)
        countries      list    country codes seen for this IP (usually 1)
    """
    rps = float(ip_stats.get("rps", 0.0))
    peak_rps = float(ip_stats.get("peak_rps", rps))
    mean_rps = float(ip_stats.get("mean_rps", rps)) or 1e-6

    # [1] burst_ratio: how spiky is the traffic?
    #     A human browser produces a burst_ratio close to 1.
    #     A flood bot can spike to 50× its mean.
    burst_ratio = peak_rps / mean_rps

    # [2] mean_inter_arrival_ms: regular bots fire at constant intervals → low std
    arrivals = ip_stats.get("inter_arrival", [])
    if arrivals:
        mean_ia = float(np.mean(arrivals))
    else:
        mean_ia = 1000.0  # assume 1 req/sec when no history

    # [3] payload_size_variance: legit browsers vary payload size; bots send
    #     uniform tiny packets (GET floods) or uniform large ones (POST floods)
    sizes = ip_stats.get("payload_sizes", [0])
    payload_var = float(np.var(sizes)) if len(sizes) > 1 else 0.0

    # [4] geo_entropy: Shannon entropy of the country distribution for this IP.
    #     A single country (expected) → entropy ≈ 0.
    #     Many countries (rotating proxy) → entropy > 1.
    countries = ip_stats.get("countries", ["XX"])
    geo_entropy = _shannon_entropy(countries)

    return [rps, burst_ratio, mean_ia, payload_var, geo_entropy]


def _shannon_entropy(items: list) -> float:
    """H(X) = -Σ p(x) log2 p(x) over the frequency distribution of items."""
    if not items:
        return 0.0
    from collections import Counter
    counts = Counter(items)
    total = len(items)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * np.log2(p + 1e-12)
    return round(entropy, 4)
