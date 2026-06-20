# IDS — Lightweight Network Intrusion Detection System

A simple, Dockerized network intrusion detection system written in Python.
It sniffs live traffic with [Scapy](https://scapy.net/), runs it through a
small rule engine, and logs alerts to a JSON file whenever something
suspicious is detected (currently: SYN floods and port scans).

This is a learning/portfolio project, not a hardened production security
tool — see [Limitations](#limitations) below.

## Features

- Live packet capture via Scapy, including loopback traffic (so it can
  detect activity targeting the host's own IP, not just external traffic)
- Rule-based detection:
  - **SYN flood** — too many SYN packets from one source in a short window
  - **Port scan** — too many distinct destination ports from one source in
    a short window
- Alerts written as line-delimited JSON to `logs/alerts.json`
- Per-source cooldown so a single ongoing scan/flood produces one alert,
  not hundreds
- Verbose debug mode for tracing the full capture → detect → alert pipeline
- Runs in Docker with `network_mode: host` so it can see real host traffic

## Architecture

```
sniffer.py   → captures packets (Scapy), hands each one to a callback
main.py      → wires sniffer → detector → alert together
detector.py  → thin pass-through to the rule engine
rules.py     → stateful detection logic (SYN flood, port scan)
alert.py     → writes alerts to logs/alerts.json, suppresses duplicates
config.py    → debug flag + tunable thresholds, shared by every module
```

Data flow for one packet:

```
sniff() → process_packet() → analyze_packet() → check_rules()
                                                        │
                                          rule matched? │ no  → discard
                                                        │ yes
                                                        ▼
                                                  send_alert()
                                                        │
                                          logs/alerts.json (host-mounted)
```


## Setup

```bash
git clone https://github.com/KripeshKhatiwada/IDS.git
cd IDS
mkdir -p logs
docker compose up --build
```

You should see:
```
IDS started — mode: RUNNING (quiet, alerts only)
```

Leave that terminal running. Alerts will stream into it and get written to
`logs/alerts.json` on your host as they happen.

## Configuration

All tunables live in `src/config.py` and `docker-compose.yml`:

| Variable / Setting       | Where               | Default | Meaning                                           |
|---------------------------|----------------------|---------|----------------------------------------------------|
| `IDS_DEBUG`               | `docker-compose.yml` | `false` | `true` = verbose per-packet trace; `false` = quiet, alerts only |
| `SYN_THRESHOLD`           | `src/config.py`      | `10`    | SYNs from one source before flagging a flood       |
| `SYN_WINDOW`               | `src/config.py`      | `5`     | Time window (seconds) for the SYN flood rule       |
| `PORT_SCAN_THRESHOLD`     | `src/config.py`      | `8`     | Distinct dest ports from one source before flagging|
| `PORT_SCAN_WINDOW`         | `src/config.py`      | `5`     | Time window (seconds) for the port scan rule       |
| `RULE_REPEAT_COOLDOWN`     | `src/config.py`      | `20`    | Seconds before the same source can re-trigger the same rule |
| `ALERT_COOLDOWN`           | `src/config.py`      | `5`     | Seconds before an identical alert message is logged again |

To enable verbose debug tracing:

```yaml
# docker-compose.yml
environment:
  - IDS_DEBUG=true
```

then `docker compose up --build` again.

## Testing it

The most reliable way to test this is to scan the host **from a different
device** on the same network (another laptop, a phone, a VM) — that
traffic crosses the real network interface the way an actual external
threat would.

```bash
# from another machine on the LAN
nmap -sS <ip-of-the-machine-running-the-IDS>
```

You can also test from the same machine (loopback traffic is captured
too), though this is less representative of real attack traffic:

```bash
sudo nmap -sS <your-own-LAN-IP>
```

Either way, watch for a line like this in the IDS terminal:

```
🚨 ALERT: Possible port scan from 192.168.1.50 -> 192.168.1.20 (14 distinct ports in 5s)
```

and confirm it landed in `logs/alerts.json`:

```bash
cat logs/alerts.json
```

it looks like for eg
{message": "Possible SYN flood from 10.0.0.119 -> 10.0.0.119:443 (11 SYNs in 5s)", "timestamp": 1781991244.7030635}
{"message": "Possible port scan from 10.0.0.119 -> 10.0.0.119 (9 distinct ports in 5s)", "timestamp": 1781991244.7055151}

## Project structure

```
.
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── logs/                 # created at runtime, mounted into the container
│   └── alerts.json
└── src/
    ├── main.py
    ├── sniffer.py
    ├── detector.py
    ├── rules.py
    ├── alert.py
    └── config.py
```

## Limitations

- Detection rules are intentionally simple (threshold-based, not
  ML/anomaly-based) — easy to evade by a deliberately slow scan.
- No persistence/rotation for `logs/alerts.json` — it grows indefinitely.
- No web UI/dashboard; alerts are JSON lines and terminal output only.
- Requires `network_mode: host`, so it's Linux-only and grants the
  container fairly broad network visibility 

## License

Add a license of your choice (e.g. MIT) if you intend others to use or
contribute to this project.