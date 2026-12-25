import hashlib
import json
import os
from datetime import datetime

BASELINE_PATH = "output/baseline.json"
MONITOR_DIR = "monitored_files"


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def create_baseline():
    os.makedirs("output", exist_ok=True)
    baseline = {}

    for root, _, files in os.walk(MONITOR_DIR):
        for name in files:
            path = os.path.join(root, name)
            baseline[path] = calculate_sha256(path)

    with open(BASELINE_PATH, "w") as f:
        json.dump(baseline, f, indent=4)

    print(f"[+] Baseline created for {len(baseline)} files in '{MONITOR_DIR}/'.")


def check_integrity():
    if not os.path.exists(BASELINE_PATH):
        print("[!] Baseline not found. Creating baseline first...")
        create_baseline()
        return []

    with open(BASELINE_PATH, "r") as f:
        baseline = json.load(f)

    incidents = []
    current_files = {}

    for root, _, files in os.walk(MONITOR_DIR):
        for name in files:
            path = os.path.join(root, name)
            current_files[path] = calculate_sha256(path)

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Check modified & deleted files
    for path, old_hash in baseline.items():
        if path not in current_files:
            incidents.append({
                "timestamp": now,
                "source": "FIM",
                "type": "File Deleted",
                "severity": "HIGH",
                "details": f"Missing file: {path}",
                "mitigation": "Restore file from backup and check access logs for deletion source."
            })
        elif current_files[path] != old_hash:
            incidents.append({
                "timestamp": now,
                "source": "FIM",
                "type": "File Modified",
                "severity": "CRITICAL",
                "details": f"Hash mismatch detected in {path}",
                "mitigation": "Isolate endpoint, verify unauthorized changes, and rotate credentials if config was altered."
            })

    # Check newly added files
    for path in current_files:
        if path not in baseline:
            incidents.append({
                "timestamp": now,
                "source": "FIM",
                "type": "New File Added",
                "severity": "MEDIUM",
                "details": f"Untracked file created: {path}",
                "mitigation": "Scan the new file for malware and update baseline if authorized."
            })

    return incidents