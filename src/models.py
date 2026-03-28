from dataclasses import dataclass
from datetime import datetime
from typing import Optional


@dataclass
class LogEvent:
    raw_line: str
    timestamp: Optional[datetime] = None
    source_ip: Optional[str] = None
    username: Optional[str] = None
    event_type: Optional[str] = None
    status: Optional[str] = None
    message: Optional[str] = None


@dataclass
class Alert:
    rule_name: str
    severity: str
    description: str
    raw_line: Optional[str] = None
    timestamp: Optional[str] = None
    source_ip: Optional[str] = None
    username: Optional[str] = None