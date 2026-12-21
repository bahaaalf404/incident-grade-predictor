"""Alert sender: plays the part of a SIEM forwarding alerts to the site over syslog.

Each alert is sent as one RFC 5424 syslog message with a JSON body, over UDP or TCP.
Uses only the Python standard library.

Two sources of alerts:

  --synthetic N     N made-up alerts, for testing the site before the model exists.
                    These are NOT real data and are never used to train or judge the model.

  --file PATH       A JSON-lines file, one alert per line. This is how the held-back
                    GUIDE alerts (the ones the model never saw) are replayed in the demo.
                    The file itself stays outside the repository.

Examples:
  python send_alerts.py --synthetic 30
  python send_alerts.py --synthetic 30 --tcp --rate 5
  python send_alerts.py --file ../data/held_back_alerts.jsonl --rate 2
"""
import argparse
import json
import random
import socket
import sys
import time
from datetime import UTC, datetime, timedelta

CATEGORIES = [
    "InitialAccess", "Exfiltration", "CommandAndControl", "Execution", "Malware",
    "SuspiciousActivity", "CredentialAccess", "Ransomware", "Impact", "LateralMovement",
    "Persistence", "PrivilegeEscalation", "Discovery", "DefenseEvasion", "Collection",
    "UnwantedSoftware", "Exploit",
]
ENTITY_TYPES = ["User", "Ip", "Machine", "File", "Process", "Url", "MailMessage", "CloudApplication"]


def _shares(rng: random.Random, names: list[str]) -> dict:
    """Random shares that add up to 1."""
    weights = [rng.random() for _ in names]
    total = sum(weights)
    return {name: round(w / total, 4) for name, w in zip(names, weights)}


def synthetic_alerts(count: int, seed: int):
    """Made-up alerts in the same shape the site expects. Not real data."""
    rng = random.Random(seed)
    now = datetime.now(UTC)
    run = now.strftime("%H%M%S")
    for number in range(1, count + 1):
        category = rng.choice(CATEGORIES)
        alerts = max(1, int(rng.expovariate(0.6)))
        evidence = max(alerts, int(rng.expovariate(0.25)))
        entities = sorted(rng.sample(ENTITY_TYPES, rng.randint(1, 4)))
        first = now - timedelta(minutes=rng.randint(1, 600))
        yield {
            "incident_id": f"demo-{run}-{seed}-{number:04d}",
            "category": category,
            "first_seen": first.isoformat(timespec="seconds"),
            "last_seen": (first + timedelta(minutes=rng.randint(0, 90))).isoformat(timespec="seconds"),
            "org_id": rng.randint(0, 500),
            "detector_id": rng.randint(0, 9000),
            "alert_title_id": rng.randint(0, 50000),
            "alert_count": alerts,
            "evidence_count": evidence,
            "detector_count": rng.randint(1, alerts),
            "alert_title_count": rng.randint(1, alerts),
            "entity_type_count": len(entities),
            "device_count": rng.randint(0, 2),
            "ip_count": rng.randint(0, 3),
            "account_count": rng.randint(0, 2),
            "suspicious_share": rng.choice([0.0, 0.0, round(rng.random(), 2)]),
            "malicious_share": rng.choice([0.0, 0.0, 0.0, round(rng.random(), 2)]),
            "category_shares": {category: 1.0},
            "entity_type_shares": _shares(rng, entities),
        }


def file_alerts(path: str):
    with open(path, encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                print(f"line {line_number} is not valid JSON, skipped", file=sys.stderr)
                continue
            if isinstance(alert, dict):
                yield alert


def syslog_frame(alert: dict, hostname: str) -> bytes:
    """One RFC 5424 message. <134> = facility local0, severity informational."""
    timestamp = datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    body = json.dumps(alert, separators=(",", ":"))
    return f"<134>1 {timestamp} {hostname} alert-sender - ALERT - {body}".encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Send alerts to the site over syslog.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--synthetic", type=int, metavar="N", help="send N made-up alerts")
    source.add_argument("--file", metavar="PATH", help="send alerts from a JSON-lines file")
    parser.add_argument("--host", default="127.0.0.1", help="where the site listens (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5514, help="syslog port (default 5514)")
    parser.add_argument("--tcp", action="store_true", help="use TCP instead of UDP")
    parser.add_argument("--rate", type=float, default=3.0, help="alerts per second (default 3)")
    parser.add_argument("--seed", type=int, default=7, help="seed for --synthetic")
    parser.add_argument("--hostname", default="demo-siem", help="hostname written in each message")
    args = parser.parse_args()

    if args.rate <= 0 or args.rate > 200:
        parser.error("--rate must be between 0 and 200")
    alerts = synthetic_alerts(args.synthetic, args.seed) if args.synthetic else file_alerts(args.file)
    delay = 1.0 / args.rate

    kind = socket.SOCK_STREAM if args.tcp else socket.SOCK_DGRAM
    sent = 0
    with socket.socket(socket.AF_INET, kind) as sock:
        if args.tcp:
            sock.connect((args.host, args.port))
        for alert in alerts:
            frame = syslog_frame(alert, args.hostname)
            if args.tcp:
                sock.sendall(str(len(frame)).encode("ascii") + b" " + frame)  # RFC 6587 octet counting
            else:
                sock.sendto(frame, (args.host, args.port))
            sent += 1
            print(f"sent {sent}: {alert.get('incident_id')} ({alert.get('category')})")
            time.sleep(delay)
    print(f"Done. {sent} alerts sent to {args.host}:{args.port} over {'TCP' if args.tcp else 'UDP'}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
