import json
import time
import os

from config import debug_print, ALERT_COOLDOWN

LOG_DIR = "logs"
LOG_FILE = os.path.join(LOG_DIR, "alerts.json")

# Tracks last time each exact alert message was logged, so one ongoing

_last_seen = {}


def send_alert(message):
    now = time.time()

    if message in _last_seen and now - _last_seen[message] < ALERT_COOLDOWN:
        debug_print("[alert] suppressed duplicate:", message)
        return

    _last_seen[message] = now

    os.makedirs(LOG_DIR, exist_ok=True)

    data = {
        "message": message,
        "timestamp": now,
    }

    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(data) + "\n")

    print(f"🚨 ALERT: {message}")