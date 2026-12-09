import json
from datetime import datetime, timedelta

from armadillo_sentinel.cowrie import parse_cowrie_line
from armadillo_sentinel.cowrie_reports import build_cowrie_reports

BASE = datetime(2026, 11, 21, 3, 0, 0)


def _cowrie(eventid, ts, password, ip, session="s1", user="root"):
    return json.dumps(
        {
            "eventid": eventid,
            "username": user,
            "password": password,
            "timestamp": ts.isoformat(timespec="microseconds") + "Z",
            "src_ip": ip,
            "session": session,
        }
    )


def _insert_cowrie(conn, lines):
    with conn.cursor() as cur:
        for raw in lines:
            ev = parse_cowrie_line(raw)
            cur.execute(
                "INSERT INTO log_events "
                "(event_time, source_ip, username, service, event_type, raw_line, source) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (
                    ev["event_time"],
                    ev["source_ip"],
                    ev["username"],
                    ev["service"],
                    ev["event_type"],
                    ev["raw_line"],
                    ev["source"],
                ),
            )


def test_cowrie_passwords_are_masked(db):
    lines = [
        _cowrie("cowrie.login.failed", BASE, "123456", "192.0.2.10"),
        _cowrie("cowrie.login.failed", BASE + timedelta(seconds=1), "123456", "192.0.2.11"),
        _cowrie("cowrie.login.success", BASE + timedelta(seconds=2), "toor", "192.0.2.10"),
    ]
    _insert_cowrie(db, lines)

    df = build_cowrie_reports()["top_senhas"]
    assert list(df.columns) == [
        "senha_mascarada",
        "fingerprint",
        "tentativas",
        "ips_distintos",
    ]
    assert all(set(value) == {"*"} for value in df["senha_mascarada"])
    assert all(len(value) == 10 for value in df["fingerprint"])
    assert int(df.loc[df["senha_mascarada"] == "******", "tentativas"].iloc[0]) == 2
