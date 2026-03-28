import re
from datetime import datetime
from models import LogEvent


FAILED_LOGIN_PATTERN = re.compile(
    r'^(?P<month>\w{3})\s+'
    r'(?P<day>\d{1,2})\s+'
    r'(?P<time>\d{2}:\d{2}:\d{2})\s+'
    r'(?P<host>\S+)\s+'
    r'(?P<service>\S+):\s+'
    r'Failed login for user (?P<username>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)$'
)

ACCEPTED_LOGIN_PATTERN = re.compile(
    r'^(?P<month>\w{3})\s+'
    r'(?P<day>\d{1,2})\s+'
    r'(?P<time>\d{2}:\d{2}:\d{2})\s+'
    r'(?P<host>\S+)\s+'
    r'(?P<service>\S+):\s+'
    r'Accepted login for user (?P<username>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)$'
)

def parse_timestamp(month: str, day: str, time_str: str) -> datetime:
    current_year = datetime.now().year
    timestamp_str = f"{current_year} {month} {day} {time_str}"
    return datetime.strptime(timestamp_str, "%Y %b %d %H:%M:%S")


def parse_line(line: str) -> LogEvent:
    failed_match = FAILED_LOGIN_PATTERN.match(line)
    if failed_match:
        data = failed_match.groupdict()
        return LogEvent(
            raw_line=line,
            timestamp=parse_timestamp(data["month"], data["day"], data["time"]),
            source_ip=data["ip"],
            username=data["username"],
            event_type="login_attempt",
            status="failed",
            message="Failed login detected"
        )
    
    accepted_match = ACCEPTED_LOGIN_PATTERN.match(line)
    if accepted_match:
        data = accepted_match.groupdict()
        return LogEvent(
            raw_line=line,
            timestamp=parse_timestamp(data["month"], data["day"], data["time"]),
            source_ip=data["ip"],
            username=data["username"],
            event_type="login_attempted",
            status="accepted",
            message="Accepted login detected"
        )
    
    return LogEvent(
        raw_line=line,
        message="Unparsed log line"
    )