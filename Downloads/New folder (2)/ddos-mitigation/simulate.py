"""
Traffic Simulator
=================
Sends synthetic HTTP request events to the DDoS detection engine's /api/ingest
endpoint so you can exercise the ML pipeline and dashboard without real clients.

Attack patterns implemented
---------------------------
  1. normal       — legitimate human browsing (low rate, variable timing, varied sizes)
  2. volumetric   — high-volume GET flood from one IP (classic DDoS)
  3. distributed  — coordinated flood from many IPs (botnet simulation)
  4. slow_loris   — slow, regular requests with tiny payloads (rate looks low but IA is suspiciously regular)
  5. amp           — amplification-style: small requests, huge response payload (large Content-Length)
  6. rotation     — attacker rotates through IPs quickly to evade per-IP limits

Run modes
---------
  python simulate.py --mode normal      # 60 seconds of human-like traffic
  python simulate.py --mode attack      # runs all attack patterns sequentially
  python simulate.py --mode mixed       # interleaves normal + attack traffic
  python simulate.py --scenario full    # complete 3-minute demo scenario
"""
import argparse
import random
import time
import threading
import sys
import requests
from datetime import datetime

# ── Configuration ─────────────────────────────────────────────────────────────
TARGET = "http://127.0.0.1:5000/api/ingest"
TIMEOUT = 2  # seconds per request

# Fake IP pools
NORMAL_IPS  = [f"10.0.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(30)]
ATTACK_IPS  = [f"203.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(5)]
BOTNET_IPS  = [f"45.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(50)]
ROTATOR_IPS = [f"91.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(200)]


# ── Send helper ───────────────────────────────────────────────────────────────

def send(ip: str, payload_size: int = 0) -> bool:
    """POST one synthetic request event to the ingest endpoint."""
    try:
        r = requests.post(
            TARGET,
            json={"ip": ip, "payload_size": payload_size},
            timeout=TIMEOUT,
        )
        return r.status_code == 200
    except Exception as exc:
        print(f"  [!] Send failed: {exc}", file=sys.stderr)
        return False


def log(msg: str):
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] {msg}")


# ── Traffic generators ────────────────────────────────────────────────────────

def normal_traffic(duration: float = 30.0, rate: float = 2.0):
    """
    Simulate legitimate users: low rate, Poisson-distributed inter-arrival,
    varied payload sizes (simulating HTML, CSS, image requests).
    """
    log(f"▶ Normal traffic — {rate} req/s across {len(NORMAL_IPS)} IPs for {duration}s")
    end = time.time() + duration
    while time.time() < end:
        ip      = random.choice(NORMAL_IPS)
        # Poisson timing: inter-arrival ~ Exponential(rate)
        delay   = random.expovariate(rate / len(NORMAL_IPS))
        payload = random.choice([0, 512, 2048, 8192, 51200, 0, 0])  # mostly small
        send(ip, payload)
        time.sleep(max(0, delay))


def volumetric_flood(duration: float = 20.0, rate: float = 200.0):
    """
    Classic volumetric flood: one IP hammers the server at very high rate.
    Both the rule-based threshold and the ML burst_ratio will fire.
    """
    ip = random.choice(ATTACK_IPS)
    log(f"▶ Volumetric flood from {ip} — {rate} req/s for {duration}s")
    end   = time.time() + duration
    delay = 1.0 / rate
    while time.time() < end:
        send(ip, payload_size=64)   # small GET-style packets
        time.sleep(delay)


def distributed_flood(duration: float = 20.0, rate_per_ip: float = 30.0):
    """
    Distributed botnet flood: many IPs each slightly below the per-IP threshold,
    but collectively overwhelming.  Tests the ML's global-pattern features.
    """
    log(f"▶ Distributed flood — {len(BOTNET_IPS)} IPs × {rate_per_ip} req/s for {duration}s")
    end = time.time() + duration
    threads = []

    def _worker(ip):
        delay = 1.0 / rate_per_ip
        while time.time() < end:
            send(ip, payload_size=64)
            time.sleep(delay)

    for ip in BOTNET_IPS:
        t = threading.Thread(target=_worker, args=(ip,), daemon=True)
        t.start()
        threads.append(t)

    for t in threads:
        t.join(timeout=duration + 2)


def slow_loris(duration: float = 20.0, num_connections: int = 20):
    """
    Slow & low attack: each 'connection' sends one request every 10s with a tiny
    payload.  Rate looks innocuous but inter_arrival_ms is suspiciously uniform —
    the ML will flag the regularity via payload_size_variance and mean_ia features.
    """
    log(f"▶ Slow Loris — {num_connections} slow connections for {duration}s")
    end = time.time() + duration

    def _conn(ip):
        while time.time() < end:
            send(ip, payload_size=1)   # tiny payload
            time.sleep(10.0 + random.uniform(-0.1, 0.1))  # extremely regular IA

    ips = [random.choice(ATTACK_IPS) for _ in range(num_connections)]
    threads = [threading.Thread(target=_conn, args=(ip,), daemon=True) for ip in ips]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=duration + 2)


def amplification_attack(duration: float = 20.0, rate: float = 50.0):
    """
    Amplification: attacker sends small requests that trigger large responses.
    We simulate this by sending a normal request rate but with a very large
    payload_size, pushing payload_size_variance high.
    """
    ip = random.choice(ATTACK_IPS)
    log(f"▶ Amplification attack from {ip} — {rate} req/s, large payloads for {duration}s")
    end   = time.time() + duration
    delay = 1.0 / rate
    while time.time() < end:
        # Uniform huge payloads — variance is 0, which is its own anomaly signal
        send(ip, payload_size=65536)
        time.sleep(delay)


def ip_rotation_attack(duration: float = 20.0, rate: float = 100.0):
    """
    IP rotation: attacker cycles through many IPs to evade per-IP rate limits.
    Individual IPs look normal; aggregate rate is high.
    In a real system geo_entropy would also spike if the IPs span many regions.
    """
    log(f"▶ IP rotation attack — {len(ROTATOR_IPS)} IPs × {rate} req/s aggregate for {duration}s")
    end   = time.time() + duration
    delay = len(ROTATOR_IPS) / rate   # spread the aggregate load across all IPs
    idx   = 0
    while time.time() < end:
        ip = ROTATOR_IPS[idx % len(ROTATOR_IPS)]
        send(ip, payload_size=64)
        idx += 1
        time.sleep(delay)


# ── Scenario runners ──────────────────────────────────────────────────────────

def run_normal(duration=60):
    normal_traffic(duration=duration, rate=3.0)


def run_attack(duration_each=20):
    log("=== ATTACK SCENARIO START ===")
    volumetric_flood(duration=duration_each)
    time.sleep(3)
    distributed_flood(duration=duration_each)
    time.sleep(3)
    slow_loris(duration=duration_each)
    time.sleep(3)
    amplification_attack(duration=duration_each)
    time.sleep(3)
    ip_rotation_attack(duration=duration_each)
    log("=== ATTACK SCENARIO END ===")


def run_mixed(duration=120):
    """Run normal and attack traffic concurrently in separate threads."""
    log("=== MIXED TRAFFIC SCENARIO START ===")
    end = time.time() + duration

    def _normal():
        while time.time() < end:
            normal_traffic(duration=10, rate=2.0)

    def _attack():
        time.sleep(15)  # let the model warm up first
        while time.time() < end:
            attack = random.choice([
                lambda: volumetric_flood(10, 150),
                lambda: distributed_flood(10, 25),
                lambda: slow_loris(10, 10),
            ])
            attack()
            time.sleep(5)  # brief pause between attacks

    t1 = threading.Thread(target=_normal, daemon=True)
    t2 = threading.Thread(target=_attack, daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    log("=== MIXED TRAFFIC SCENARIO END ===")


def run_full_demo():
    """
    3-minute scripted demo:
      0:00–0:30  Normal browsing (model warm-up)
      0:30–0:50  Volumetric flood → model should flag / block
      0:50–1:10  Distributed botnet
      1:10–1:30  Normal again (model recovers)
      1:30–1:50  Slow Loris (low-rate anomaly — ML-only detection)
      1:50–2:10  Amplification
      2:10–2:30  IP rotation
      2:30–3:00  Normal cool-down
    """
    log("=== FULL DEMO SCENARIO (3 min) START ===")
    steps = [
        (normal_traffic,       {"duration": 30, "rate": 3.0},           "Warm-up: normal traffic"),
        (volumetric_flood,     {"duration": 20, "rate": 200.0},         "Attack: volumetric flood"),
        (distributed_flood,    {"duration": 20, "rate_per_ip": 30.0},   "Attack: distributed botnet"),
        (normal_traffic,       {"duration": 20, "rate": 2.0},           "Recovery: normal traffic"),
        (slow_loris,           {"duration": 20, "num_connections": 15}, "Attack: slow loris"),
        (amplification_attack, {"duration": 20, "rate": 60.0},          "Attack: amplification"),
        (ip_rotation_attack,   {"duration": 20, "rate": 120.0},         "Attack: IP rotation"),
        (normal_traffic,       {"duration": 30, "rate": 2.5},           "Cool-down: normal traffic"),
    ]
    for fn, kwargs, desc in steps:
        log(f">>> {desc}")
        fn(**kwargs)
        time.sleep(2)

    log("=== FULL DEMO SCENARIO END ===")


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    global TARGET  # must be declared before TARGET is referenced below

    parser = argparse.ArgumentParser(description="DDoS Detection System Traffic Simulator")
    parser.add_argument("--mode", choices=["normal", "attack", "mixed"], default=None,
                        help="Predefined traffic mode")
    parser.add_argument("--scenario", choices=["full"], default=None,
                        help="Run a scripted demo scenario")
    parser.add_argument("--target", default=TARGET,
                        help=f"Ingest endpoint URL (default: {TARGET})")
    parser.add_argument("--duration", type=int, default=60,
                        help="Duration in seconds (for normal/attack modes)")
    args = parser.parse_args()

    TARGET = args.target  # reassign module-level default to CLI arg

    # Health check
    try:
        r = requests.get(TARGET.replace("/ingest", "").replace("/api", "/api/metrics"), timeout=3)
        log(f"Server reachable — status {r.status_code}")
    except Exception as exc:
        log(f"WARNING: Cannot reach server at {TARGET}: {exc}")
        log("Make sure app.py is running first.")

    if args.scenario == "full":
        run_full_demo()
    elif args.mode == "normal":
        run_normal(args.duration)
    elif args.mode == "attack":
        run_attack(args.duration // 5)
    elif args.mode == "mixed":
        run_mixed(args.duration)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
