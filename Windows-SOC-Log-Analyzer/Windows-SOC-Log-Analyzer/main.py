"""
Windows SOC Log Analyzer
A beginner-friendly defensive security project for analyzing Windows-style
logon events exported to CSV. Uses only Python's standard library.
"""

import argparse
import csv
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_LOG = BASE_DIR / "data" / "sample_logs.csv"
DEFAULT_REPORT_DIR = BASE_DIR / "reports"
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


def load_events(csv_path):
    """Load and validate CSV security events."""
    events = []
    required = {"timestamp", "event_id", "username", "source_ip", "status"}

    with open(csv_path, newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            missing = required - set(reader.fieldnames or [])
            raise ValueError(f"CSV is missing required columns: {', '.join(sorted(missing))}")

        for line_number, row in enumerate(reader, start=2):
            try:
                timestamp = datetime.strptime(row["timestamp"].strip(), TIMESTAMP_FORMAT)
            except (ValueError, AttributeError):
                print(f"[WARNING] Skipping line {line_number}: invalid timestamp.")
                continue

            event_id = (row.get("event_id") or "").strip()
            if not event_id:
                print(f"[WARNING] Skipping line {line_number}: missing event_id.")
                continue

            events.append({
                "timestamp": timestamp,
                "event_id": event_id,
                "username": (row.get("username") or "Unknown").strip() or "Unknown",
                "source_ip": (row.get("source_ip") or "Unknown").strip() or "Unknown",
                "status": (row.get("status") or "").strip(),
            })

    return events


def detect_brute_force(events, threshold=5, window_minutes=10):
    """
    Detect threshold-or-more failed logons for the same source IP and account
    inside a rolling time window. This is a triage heuristic, not proof of attack.
    """
    grouped = defaultdict(list)
    for event in events:
        if event["event_id"] == "4625":
            grouped[(event["source_ip"], event["username"])].append(event["timestamp"])

    alerts = []
    window = timedelta(minutes=window_minutes)

    for (source_ip, username), timestamps in grouped.items():
        timestamps.sort()
        left = 0
        best = None

        for right, current in enumerate(timestamps):
            while current - timestamps[left] > window:
                left += 1
            count = right - left + 1
            if best is None or count > best["count"]:
                best = {
                    "count": count,
                    "start": timestamps[left],
                    "end": current,
                }

        if best and best["count"] >= threshold:
            alerts.append({
                "source_ip": source_ip,
                "username": username,
                "attempts": best["count"],
                "start": best["start"],
                "end": best["end"],
                "severity": "HIGH",
                "rule": "BRUTE_FORCE_001",
                "mitre": "T1110 - Brute Force",
                "description": (
                    f"{best['count']} failed logons for account '{username}' "
                    f"from {source_ip} within {window_minutes} minutes."
                ),
            })

    return sorted(alerts, key=lambda item: item["attempts"], reverse=True)


def write_report(alerts, events, report_dir):
    """Write a readable plain-text incident summary."""
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / "alerts_report.txt"
    failed_count = sum(event["event_id"] == "4625" for event in events)
    success_count = sum(event["event_id"] == "4624" for event in events)

    with report_path.open("w", encoding="utf-8") as report:
        report.write("WINDOWS SOC LOG ANALYZER - INVESTIGATION REPORT\n")
        report.write("=" * 58 + "\n")
        report.write("Data source: CSV log file supplied to the analyzer\n")
        report.write("Note: alerts are leads for investigation, not proof of compromise.\n\n")
        report.write(f"Total events analyzed: {len(events)}\n")
        report.write(f"Failed logons (4625): {failed_count}\n")
        report.write(f"Successful logons (4624): {success_count}\n")
        report.write(f"Alerts generated: {len(alerts)}\n\n")

        if not alerts:
            report.write("No brute-force threshold was met.\n")
        for number, alert in enumerate(alerts, start=1):
            report.write(f"ALERT {number}: {alert['severity']}\n")
            report.write("-" * 58 + "\n")
            report.write(f"Rule: {alert['rule']}\n")
            report.write(f"Source IP: {alert['source_ip']}\n")
            report.write(f"Target account: {alert['username']}\n")
            report.write(f"Failed attempts in window: {alert['attempts']}\n")
            report.write(f"Window: {alert['start']} to {alert['end']}\n")
            report.write(f"MITRE ATT&CK: {alert['mitre']}\n")
            report.write(f"Reason: {alert['description']}\n\n")

    return report_path


def main():
    parser = argparse.ArgumentParser(
        description="Analyze Windows-style CSV logon events for repeated failed logons."
    )
    parser.add_argument("--input", type=Path, default=DEFAULT_LOG,
                        help="Path to a CSV file (default: data/sample_logs.csv)")
    parser.add_argument("--threshold", type=int, default=5,
                        help="Failed logons required to trigger an alert (default: 5)")
    parser.add_argument("--window", type=int, default=10,
                        help="Rolling detection window in minutes (default: 10)")
    parser.add_argument("--report-dir", type=Path, default=DEFAULT_REPORT_DIR,
                        help="Directory where the text report will be saved")
    args = parser.parse_args()

    if args.threshold < 1 or args.window < 1:
        parser.error("--threshold and --window must be positive integers")

    try:
        events = load_events(args.input)
    except FileNotFoundError:
        print(f"[ERROR] Input file not found: {args.input}")
        raise SystemExit(1)
    except (OSError, ValueError) as error:
        print(f"[ERROR] Could not read input file: {error}")
        raise SystemExit(1)

    alerts = detect_brute_force(events, args.threshold, args.window)
    report_path = write_report(alerts, events, args.report_dir)

    print("\n" + "=" * 52)
    print("             WINDOWS SOC LOG ANALYZER")
    print("=" * 52)
    print(f"Input file: {args.input}")
    print(f"Events analyzed: {len(events)}")
    print(f"Failed logons: {sum(e['event_id'] == '4625' for e in events)}")
    print(f"Successful logons: {sum(e['event_id'] == '4624' for e in events)}")
    print(f"Alerts generated: {len(alerts)}")

    for alert in alerts:
        print("\n[HIGH] POSSIBLE BRUTE-FORCE ACTIVITY")
        print(f"  Source IP : {alert['source_ip']}")
        print(f"  Account   : {alert['username']}")
        print(f"  Attempts  : {alert['attempts']}")
        print(f"  Rule      : {alert['rule']}")
        print(f"  ATT&CK    : {alert['mitre']}")

    print(f"\nReport saved to: {report_path}")
    print("Reminder: investigate alerts; a threshold match is not proof of an attack.")


if __name__ == "__main__":
    main()
