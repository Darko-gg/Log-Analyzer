from models import Alert


def print_alerts(alerts: list[Alert]) -> None:
    if not alerts:
        print("\nNo alerts detected.")
        return
    
    print("\n=== ALERTS ===\n")

    for i, alert in enumerate(alerts, start=1):
        print(f"Alert {i}")
        print(f"  Rule Name  : {alert.rule_name}")
        print(f"  Severity  : {alert.severity}")
        print(f"  Description  : {alert.description}")
        print(f"  Timestamp  : {alert.timestamp}")
        print(f"  Username  : {alert.username}")
        print(f"  Source IP  : {alert.source_ip}")
        print(f"  Raw Line  : {alert.raw_line}")
        print()