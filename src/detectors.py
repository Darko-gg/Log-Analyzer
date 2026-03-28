from collections import Counter
from models import Alert, LogEvent


def detect_failed_logins(events: list[LogEvent]) -> list[Alert]:
    alerts = []

    for event in events:
        if event.event_type == "login_attempt" and event.status == "failed":
            alert = Alert(
                rule_name="Failed Login Detected",
                severity="medium",
                description=f"Failed login detected for user '{event.username}' for IP {event.source_ip}",
                raw_line=event.raw_line,
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                username=event.username
            )
            alerts.append(alert)

    
    return alerts


def detect_suspicious_ips(events: list[LogEvent], threshold: int = 3) -> list[Alert]:
    failed_ip_events = [
        event for event in events
        if event.event_type == "login_attempt"
        and event.status == "failed"
        and event.source_ip
    ]

    ip_counts = Counter(event.source_ip for event in failed_ip_events)

    alerts = []

    for ip, count in ip_counts.items():
        if count >= threshold:
            matching_events = [event for event in failed_ip_events if event.source_ip == ip]
            latest_event = matching_events[-1]

            alert = Alert(
                rule_name="Suspicious IP Pattern",
                severity="high",
                description=f"IP {ip} generated {count} failed login attempts",
                raw_line=latest_event.raw_line,
                timestamp=latest_event.timestamp,
                source_ip=ip,
                username=None
            )
            alerts.append(alert)

        return alerts
    

def detect_time_anomalies(
        events: list[LogEvent],
        start_hour: int = 6,
        end_hour: int = 23
) -> list[Alert]:
    alerts = []

    for event in events:
        if event.event_type != "login_attempt" or event.timestamp is None:
            continue

        event_hour = event.timestamp.hour

        if event_hour < start_hour or event_hour >= end_hour:
            alert = Alert(
                rule_name="Time-Based Anomaly",
                severity="medium",
                description=(
                    f"Login activity for user '{event.username}' occured at an unusual hour "
                    f"({event.timestamp.strftime('%H:%M:%S')}) from IP {event.source_ip}"
                ),
                raw_line=event.raw_line,
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                username=event.username
            )
            alerts.append(alert)

    return alerts