from fim_monitor import create_baseline, check_integrity
from log_analyzer import analyze_logs
from reporter import generate_reports


def main():
    print("=========================================")
    print("  SECURITY INCIDENT DETECTION & ANALYSIS ")
    print("=========================================")
    print("1. Create / Reset File Integrity Baseline")
    print("2. Run Full Security Scan & Generate Reports")

    choice = input("\nSelect option (1 or 2): ").strip()

    if choice == "1":
        create_baseline()
    elif choice == "2":
        fim_incidents = check_integrity()
        log_incidents = analyze_logs()
        all_incidents = fim_incidents + log_incidents

        print(f"\n[!] Total Incidents Detected: {len(all_incidents)}")
        for inc in all_incidents:
            print(f"    [{inc['severity']}] {inc['type']} -> {inc['details']}")

        generate_reports(all_incidents)
    else:
        print("Invalid choice.")


if __name__ == "__main__":
    main()