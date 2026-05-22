"""SSH authentication log parser."""

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional


@dataclass
class FailedLoginAttempt:
    """Represents a single failed SSH login attempt."""
    timestamp: datetime
    source_ip: str
    target_user: str
    auth_method: str
    raw_log: str


FAILED_LOGIN_PATTERN = re.compile(
    r'(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+'
    r'\S+\s+sshd\[\d+\]:\s+'
    r'Failed\s+(?P<auth_method>\w+)\s+for\s+'
    r'(?:invalid\s+user\s+)?(?P<user>\S+)\s+'
    r'from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+'
    r'port\s+\d+'
)


def parse_log_line(line: str, current_year: Optional[int] = None) -> Optional[FailedLoginAttempt]:
    """Parse a single auth.log line and return a FailedLoginAttempt if matched."""
    match = FAILED_LOGIN_PATTERN.search(line)
    if not match:
        return None

    if current_year is None:
        current_year = datetime.now().year

    ts_str = f"{current_year} {match.group('month')} {match.group('day')} {match.group('time')}"
    timestamp = datetime.strptime(ts_str, "%Y %b %d %H:%M:%S")

    return FailedLoginAttempt(
        timestamp=timestamp,
        source_ip=match.group('ip'),
        target_user=match.group('user'),
        auth_method=match.group('auth_method'),
        raw_log=line.strip()
    )


def parse_log_file(log_path: Path) -> Iterator[FailedLoginAttempt]:
    """Parse an auth.log file and yield each failed login attempt."""
    with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            attempt = parse_log_line(line)
            if attempt:
                yield attempt