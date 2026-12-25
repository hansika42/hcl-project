from collections import defaultdict
import os

LOG_FILE = "logs/sample_auth.log"
BRUTE_FORCE_THRESHOLD = 3


def analyze_logs():
    if not os.path.exists(LOG_FILE):
        print(f"[!] Log file '{LOG_FILE}' not found.")
        return []

    incidents = []
    failed_attempts = defaultdict(int)

    with open(LOG_FILE, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            parts = line.split()
            timestamp = f"{parts[0]} {parts[1]}" if len(parts) >= 2 else "Unknown"

            if "FAILED_LOGIN" in line:
                ip = parts[-1]
                failed_attempts[ip] += 1
                if failed_attempts[ip] == BRUTE_FORCE_THRESHOLD:
                    incidents.append({
                        "timestamp": timestamp,
                        "source": "Auth Log",
                        "type": "Brute Force Attack",
                        "severity": "HIGH",
                        "details": f"Multiple failed logins ({failed_attempts[ip]}+) from IP {ip}",
                        "mitigation": f"Block IP {ip} on firewall, enforce account lockout, and enable MFA."
                    })

            elif "UNAUTHORIZED_ACCESS" in line:
                incidents.append({
                    "timestamp": timestamp,
                    "source": "System Log",
                    "type": "Unauthorized Access",
                    "severity": "HIGH",
                    "details": line,
                    "mitigation": "Review RBAC permissions, apply least privilege, and audit user session."
                })

            elif "MALWARE_ALERT" in line:
                incidents.append({
                    "timestamp": timestamp,
                    "source": "EDR/IDS",
                    "type": "Malware Behavior",
                    "severity": "CRITICAL",
                    "details": line,
                    "mitigation": "Quarantine affected host immediately, run full AV scan, and collect forensic artifacts."
                })

    return incidents