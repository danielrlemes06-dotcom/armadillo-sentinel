import re
from datetime import datetime

from .cowrie import parse_cowrie_file

LINE_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-/]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

IP = r"(?P<ip>[0-9a-fA-F:.]+)"
PATTERNS = [
    ("login_failed", re.compile(r"Failed \w+ for (?:invalid user )?(?P<user>\S+) from " + IP)),
    ("login_success", re.compile(r"Accepted \w+ for (?P<user>\S+) from " + IP)),
    ("invalid_user", re.compile(r"Invalid user (?P<user>\S+) from " + IP)),
]


def parse_line(line, year, source="auth.log"):
    m = LINE_RE.match(line.rstrip("\r\n"))
    if not m:
        return None
    for event_type, pattern in PATTERNS:
        hit = pattern.search(m["msg"])
        if hit:
            ts = datetime.strptime(
                f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S"
            )
            return {
                "event_time": ts,
                "source_ip": hit["ip"],
                "username": hit["user"],
                "service": m["proc"],
                "event_type": event_type,
                "raw_line": line.rstrip("\r\n"),
                "source": source,
            }
    return None


def detect_format(path):
    """Cowrie grava um objeto JSON por linha; syslog comeca com a data."""
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            stripped = line.strip()
            if stripped:
                return "cowrie" if stripped.startswith("{") else "syslog"
    return "syslog"


# sshd pode registrar a mesma tentativa em duas linhas: "Invalid user X from IP"
# e "Failed password for invalid user X from IP". A segunda ja representa a falha,
# entao descartamos a primeira quando as duas estao proximas no tempo.
DUPLICATE_WINDOW_SECONDS = 10


def _drop_redundant_invalid_user(events):
    failures = {}
    for event in events:
        if event["event_type"] == "login_failed":
            key = (event["source_ip"], event["username"])
            failures.setdefault(key, []).append(event["event_time"])

    if not failures:
        return events

    result = []
    for event in events:
        if event["event_type"] == "invalid_user":
            times = failures.get((event["source_ip"], event["username"]), ())
            if any(
                abs((failure - event["event_time"]).total_seconds())
                <= DUPLICATE_WINDOW_SECONDS
                for failure in times
            ):
                continue
        result.append(event)
    return result


def parse_file(path, year=None, source="auth.log"):
    if detect_format(path) == "cowrie":
        return parse_cowrie_file(path)
    year = year or datetime.now().year
    events = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            event = parse_line(line, year, source)
            if event:
                events.append(event)
    return _drop_redundant_invalid_user(events)
