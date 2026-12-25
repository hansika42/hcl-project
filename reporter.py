import csv
import os
from collections import Counter
from datetime import datetime

CSV_REPORT = "output/incidents.csv"
HTML_REPORT = "output/incident_report.html"


def generate_reports(incidents):
    os.makedirs("output", exist_ok=True)

    # 1. Save CSV
    fieldnames = ["timestamp", "source", "type", "severity", "details", "mitigation"]
    with open(CSV_REPORT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(incidents)

    # 2. Severity Summary for Trend Analysis
    counts = Counter(i["severity"] for i in incidents)
    rows_html = ""
    for inc in incidents:
        color = {
            "CRITICAL": "#d32f2f",
            "HIGH": "#f57c00",
            "MEDIUM": "#fbc02d",
            "LOW": "#388e3c"
        }.get(inc["severity"], "#555")

        rows_html += f"""
        <tr>
            <td>{inc['timestamp']}</td>
            <td>{inc['source']}</td>
            <td>{inc['type']}</td>
            <td style="color:{color}; font-weight:bold;">{inc['severity']}</td>
            <td>{inc['details']}</td>
            <td>{inc['mitigation']}</td>
        </tr>"""

    html_content = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Security Incident Detection Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 24px; background: #f4f6f8; }}
        h1 {{ color: #1a237e; }}
        .summary {{ display: flex; gap: 16px; margin-bottom: 20px; }}
        .card {{ background: #fff; padding: 14px 22px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        table {{ width: 100%; border-collapse: collapse; background: #fff; }}
        th, td {{ border: 1px solid #ddd; padding: 10px; text-align: left; font-size: 14px; }}
        th {{ background: #1a237e; color: #fff; }}
    </style>
</head>
<body>
    <h1>Security Incident Detection & Analysis Report</h1>
    <p><strong>Generated on:</strong> {datetime.now().strftime("%Y-%m-%d %H:%M:%S")} | <strong>Total Incidents:</strong> {len(incidents)}</p>
    <div class="summary">
        <div class="card"><strong>CRITICAL:</strong> {counts.get("CRITICAL", 0)}</div>
        <div class="card"><strong>HIGH:</strong> {counts.get("HIGH", 0)}</div>
        <div class="card"><strong>MEDIUM:</strong> {counts.get("MEDIUM", 0)}</div>
        <div class="card"><strong>LOW:</strong> {counts.get("LOW", 0)}</div>
    </div>
    <table>
        <tr>
            <th>Timestamp</th>
            <th>Source</th>
            <th>Incident Type</th>
            <th>Severity</th>
            <th>Details</th>
            <th>Recommended Mitigation</th>
        </tr>
        {rows_html}
    </table>
</body>
</html>"""

    with open(HTML_REPORT, "w", encoding="utf-8") as f:
        f.write(html_content)

    print(f"[+] Reports generated:\n    - {CSV_REPORT}\n    - {HTML_REPORT}")