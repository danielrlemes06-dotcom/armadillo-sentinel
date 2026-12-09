from datetime import datetime, timedelta

from armadillo_sentinel.reports import build_reports

BASE = datetime(2026, 11, 21, 3, 0, 0)
IP = "203.0.113.50"


def _insert_ssh(conn, rows):
    with conn.cursor() as cur:
        for ts, ip, user, kind in rows:
            cur.execute(
                "INSERT INTO log_events "
                "(event_time, source_ip, username, service, event_type, raw_line, source) "
                "VALUES (%s, %s, %s, 'sshd', %s, %s, 'test')",
                (ts, ip, user, kind, f"{ts.isoformat()} {ip} {kind} {user}"),
            )


def test_reports_count_invalid_user_as_failure(db):
    rows = [(BASE + timedelta(seconds=i), IP, "root", "login_failed") for i in range(2)]
    rows += [
        (BASE + timedelta(seconds=10 + i), IP, "admin", "invalid_user") for i in range(3)
    ]
    _insert_ssh(db, rows)

    reports = build_reports()
    assert int(reports["resumo"].iloc[0]["falhas"]) == 5
    assert int(reports["eventos_por_dia"].iloc[0]["falhas"]) == 5
    assert int(reports["top_ips_falhas"].iloc[0]["falhas"]) == 5
    assert int(reports["falhas_por_hora"].set_index("hora").loc[BASE.hour, "falhas"]) == 5
