# Security Incident Detection and Analysis Tool

A lightweight, Python-based Security Operations Center (SOC) utility designed to detect, classify, analyze, and report security incidents across file systems and authentication logs.

## Objective
To automate early threat detection, severity classification, incident logging, and mitigation guidance using File Integrity Monitoring (FIM) and log analysis workflows.

## Features
- **Multi-File Integrity Monitoring (`fim_monitor.py`):** Generates SHA-256 cryptographic baselines for an entire directory and detects modified, deleted, or newly added files.
- **Security Log Analysis (`log_analyzer.py`):** Scans authentication and system logs to identify brute-force login attempts, unauthorized access, and malware alerts.
- **Severity Classification:** Automatically categorizes detected incidents into `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` severity levels.
- **Actionable Mitigation Tips:** Provides remediation recommendations for every detected incident type.
- **Automated Reporting (`reporter.py`):** Exports structured incident logs to CSV (`incidents.csv`) and generates a visual HTML dashboard (`incident_report.html`) with severity summary cards.

## Project Structure
```text
security-incident-detector/
├── main.py                  # Main menu & execution script
├── fim_monitor.py           # SHA-256 folder-level File Integrity Monitor
├── log_analyzer.py          # Authentication & system log analyzer
├── reporter.py              # CSV & HTML dashboard report generator
├── monitored_files/         # Directory monitored for unauthorized changes
│   ├── config.ini
│   └── database_backup.txt
├── logs/                    # Security log files for analysis
│   └── sample_auth.log
└── output/                  # Auto-generated baseline and reports
    ├── baseline.json
    ├── incidents.csv
    └── incident_report.html
