from reader import read_log_file
from parser import parse_line
from detectors import (
    detect_failed_logins,
    detect_suspicious_ips,
    detect_time_anomalies
)
from reporter import print_alerts


def main():
    file_path = input("Enter the path to your log file: ").strip()

    try:
        lines = read_log_file(file_path)
        events = [parse_line(line) for line in lines]

        print(f"\nSuccessfuly read and parsed {len(events)} log lines.\n")

        failed_login_alerts = detect_failed_logins(events)
        suspicious_ip_alerts = detect_suspicious_ips(events)
        time_anomaly_alerts = detect_time_anomalies(events)

        all_alerts = failed_login_alerts + suspicious_ip_alerts + time_anomaly_alerts

        print_alerts(all_alerts)

    except Exception as error:
        print(f"\nError: {error}")

if __name__ == "__main__":
    main()