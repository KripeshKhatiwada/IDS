import os


def _env_bool(name, default=False):
    val = os.getenv(name)
    if val is None:
        return default
    return val.lower() in ("1", "true", "yes", "on")


# Flip with `IDS_DEBUG=true` in docker-compose.yml (or `export IDS_DEBUG=true`
# before `docker compose up`) while you're testing the pipeline.
# Leave it false once you're actually running the IDS against real traffic.
DEBUG = _env_bool("IDS_DEBUG", default=False)


def debug_print(*args):
    """Only prints when IDS_DEBUG=true. Use for pipeline/wiring checks,
    not for real alerts (those always print via alert.py)."""
    if DEBUG:
        print(*args)


# --- Detection thresholds  rn---
SYN_THRESHOLD = 10       # SYNs from one source...
SYN_WINDOW = 5           # ...within this many seconds -> flag as SYN flood

PORT_SCAN_THRESHOLD = 8  # distinct dest ports from one source...
PORT_SCAN_WINDOW = 5     # ...within this many seconds -> flag as port scan

ALERT_COOLDOWN = 5       
                          # from being spammed by one ongoing scan)
