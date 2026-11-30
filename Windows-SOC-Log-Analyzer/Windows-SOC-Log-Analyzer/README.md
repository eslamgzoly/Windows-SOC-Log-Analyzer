# Windows SOC Log Analyzer

A beginner-friendly defensive cybersecurity portfolio project that analyzes Windows-style logon events from a CSV file and flags repeated failed logons that may indicate brute-force activity.

> **Important:** This repository includes synthetic sample data for demonstration. The sample IP addresses are reserved for documentation (RFC 5737) and are not real attacker addresses. A detection alert is an investigation lead, not proof of compromise.

## Features

- Reads CSV security events with Python's standard library (no third-party packages required).
- Recognizes Windows Security Event ID `4625` (failed logon) and `4624` (successful logon).
- Groups failed logons by source IP and target account.
- Uses a rolling time window to detect repeated failures.
- Allows the detection threshold and time window to be changed from the command line.
- Creates a readable text incident report.
- Includes unit tests for the detection logic.

## Screenshots

The images below illustrate expected output from synthetic sample data; they are not captures from a live Windows endpoint.

![Terminal detection alert](screenshots/01-terminal-detection-alert.png)

![Generated incident report](screenshots/02-incident-report-in-vscode.png)

## Requirements

- Windows 10/11 (also works on other operating systems with Python)
- Python 3.10 or later
- No external Python packages required

## Quick start (Windows)

1. Download or clone this repository.
2. Extract the ZIP if you downloaded it.
3. Open the extracted `Windows-SOC-Log-Analyzer` folder in VS Code.
4. Double-click `run_analyzer.bat`, or open a terminal in this folder and run:

```powershell
python main.py
```

The default sample file is `data/sample_logs.csv`. The report is created at `reports/alerts_report.txt`.

If `python` is not recognized, try:

```powershell
py main.py
```

## Customize the detection

Default rule: at least **5 failed logons for the same source IP and account within 10 minutes**.

Try a stricter threshold:

```powershell
python main.py --threshold 3 --window 5
```

Analyze another CSV:

```powershell
python main.py --input data/my_events.csv
```

CSV columns required:

| Column | Description |
|---|---|
| `timestamp` | `YYYY-MM-DD HH:MM:SS` |
| `event_id` | Windows event ID, such as `4625` or `4624` |
| `username` | Account name |
| `source_ip` | Source IP address, if available |
| `status` | Human-readable status |

## Run the tests

```powershell
python -m unittest discover -s tests -v
```

## How the detection works

1. Load and validate event rows.
2. Keep Event ID `4625` records for brute-force analysis.
3. Group records by `(source_ip, username)`.
4. Sort each group by timestamp.
5. Count events in a rolling 10-minute window.
6. Raise a HIGH-priority alert when the count reaches the configured threshold.

## Windows Event Log integration

Windows Security Event ID `4625` represents a failed logon and `4624` represents a successful logon. On a Windows machine, authorized users can export relevant events from Event Viewer or PowerShell and transform them into the CSV schema above.

This starter repository intentionally uses synthetic data by default. Do not commit raw Windows Security logs, usernames, internal hostnames, private IP information, or other sensitive organizational data to a public repository. Only use logs you are authorized to access.

## MITRE ATT&CK

The detection is broadly associated with **T1110 – Brute Force**. This is a high-level mapping, not a claim that every cluster of failed logons is malicious.

## Limitations

- It analyzes CSV data; it is not a live SIEM or real-time endpoint agent.
- It uses a simple threshold heuristic and may produce false positives.
- It does not enrich IP addresses or identify the person behind an address.
- Event fields may vary depending on Windows version, logon type, and collection method.
- Missing or unavailable source IP values can reduce detection usefulness.

## Suggested future improvements

- Parse EVTX exports or structured Windows Event Log XML.
- Add additional detection rules and logon-type context.
- Add tests for malformed rows and boundary conditions.
- Build a Streamlit dashboard for alert visualization.
- Add JSON reports and severity/risk explanations.

## Portfolio and academic integrity

This project is a learning demonstration. Before listing it on a CV or scholarship application, run it yourself, review the code, understand the detection logic, and be ready to explain its assumptions, limitations, and test results. Clearly describe it as a personal learning project.

## Author

Add your name, GitHub profile, and contact details here if you want to make them public.
