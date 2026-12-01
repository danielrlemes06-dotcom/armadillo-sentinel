import json
from datetime import datetime, timedelta

from armadillo_sentinel.cowrie import parse_cowrie_line
from armadillo_sentinel.detectors import detect_honeypot_intrusions

BASE = datetime(2026, 11, 24, 3, 0, 0)
IP = "192.0.2.10"


def line(offset, eventid, session, ip=IP, **extra):
    ts = (BASE + timedelta(seconds=offset)).isoformat(timespec="microseconds") + "Z"
    return json.dumps(
        {"eventid": eventid, **extra, "timestamp": ts, "src_ip": ip, "session": session}
    )


def attack_session(session, n_commands, ip=IP, start=0, login=True):
    lines = [line(start, "cowrie.login.failed", session, ip, username="root", password="123456")]
    if login:
        lines.append(
            line(start + 1, "cowrie.login.success", session, ip, username="root", password="toor")
        )
    for i in range(n_commands):
        lines.append(line(start + 2 + i, "cowrie.command.input", session, ip, input=f"cmd{i}"))
    return lines


def insert_lines(conn, lines):
    with conn.cursor() as cur:
        for raw in lines:
            ev = parse_cowrie_line(raw)
            cur.execute(
                "INSERT INTO log_events "
                "(event_time, source_ip, username, service, event_type, raw_line, source) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (ev["event_time"], ev["source_ip"], ev["username"], ev["service"],
                 ev["event_type"], ev["raw_line"], ev["source"]),
            )


def run(conn, detector):
    with conn.cursor() as cur:
        return detector(cur)


def alerts(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT alert_type, host(source_ip), severity FROM alerts ORDER BY id")
        return cur.fetchall()


def test_login_with_commands_raises_high_alert(db):
    insert_lines(db, attack_session("s1", 3))
    assert run(db, detect_honeypot_intrusions) == 1
    assert alerts(db) == [("honeypot_intrusion", IP, "high")]


def test_login_without_commands_is_ignored(db):
    insert_lines(db, attack_session("s1", 0))
    assert run(db, detect_honeypot_intrusions) == 0


def test_commands_without_honeypot_login_are_ignored(db):
    insert_lines(db, attack_session("s1", 3, login=False))
    assert run(db, detect_honeypot_intrusions) == 0


def test_one_alert_per_intruding_session(db):
    lines = (
        attack_session("s1", 2)
        + attack_session("s2", 1, start=100)
        + attack_session("s3", 0, start=200)
    )
    insert_lines(db, lines)
    assert run(db, detect_honeypot_intrusions) == 2
    assert len(alerts(db)) == 2


def test_non_cowrie_rows_do_not_break_the_view(db):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO log_events "
            "(event_time, source_ip, username, service, event_type, raw_line, source) "
            "VALUES (%s, %s, 'root', 'sshd', 'honeypot_login', 'linha que nao e json', 'test')",
            (BASE, IP),
        )
    assert run(db, detect_honeypot_intrusions) == 0
