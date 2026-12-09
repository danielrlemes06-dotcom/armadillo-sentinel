import csv
from datetime import datetime, timedelta

import psycopg2
import pytest

from armadillo_sentinel.cli import main

BASE = datetime(2026, 11, 21, 3, 0, 0)
ATTACKER = "203.0.113.50"

LOG = (
    "Nov 21 03:10:00 srv01 sshd[1]: "
    f"Failed password for root from {ATTACKER} port 1 ssh2\n"
    "Nov 21 03:10:05 srv01 sshd[2]: "
    f"Failed password for admin from {ATTACKER} port 2 ssh2\n"
)


def _insert_failures(conn, n):
    with conn.cursor() as cur:
        for i in range(n):
            cur.execute(
                "INSERT INTO log_events "
                "(event_time, source_ip, username, service, event_type, raw_line, source) "
                "VALUES (%s, %s, 'root', 'sshd', 'login_failed', %s, 'test')",
                (
                    BASE + timedelta(seconds=i * 5),
                    ATTACKER,
                    f"{BASE.isoformat()} {i} {ATTACKER}",
                ),
            )


def test_version_exits_zero(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.startswith("sentinel ")


def test_import_command_is_idempotent(db, tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text(LOG, encoding="utf-8")

    main(["import", str(log)])
    first = capsys.readouterr().out
    main(["import", str(log)])
    second = capsys.readouterr().out

    assert first.startswith("2 eventos importados de")
    assert second.startswith("0 eventos importados de")
    with db.cursor() as cur:
        cur.execute("SELECT count(*) FROM log_events")
        assert cur.fetchone()[0] == 2


def test_detect_and_alerts_commands(db, capsys):
    _insert_failures(db, 10)

    main(["detect"])
    assert "brute_force: 1 alerta(s)" in capsys.readouterr().out

    main(["alerts"])
    out = capsys.readouterr().out
    assert "brute_force" in out
    assert "Calculado em:" in out


def test_report_csv_export_masks_passwords(db, tmp_path, monkeypatch, capsys):
    main(["demo"])
    capsys.readouterr()

    monkeypatch.chdir(tmp_path)
    main(["report", "--csv"])
    capsys.readouterr()

    reports = tmp_path / "reports"
    assert (reports / "resumo.csv").exists()
    assert (reports / "top_senhas.csv").exists()

    with (reports / "top_senhas.csv").open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == [
            "senha_mascarada",
            "fingerprint",
            "tentativas",
            "ips_distintos",
        ]
        rows = list(reader)
    assert rows
    assert all(set(row["senha_mascarada"]) <= {"*"} for row in rows)


def test_import_missing_file_is_friendly(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["import", "arquivo-que-nao-existe.log"])
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "arquivo não encontrado" in err
    assert "Traceback" not in err


def test_database_error_is_friendly(monkeypatch, capsys):
    def unavailable():
        raise psycopg2.OperationalError("postgres indisponivel")

    monkeypatch.setattr("armadillo_sentinel.db.get_connection", unavailable)
    monkeypatch.setattr("armadillo_sentinel.detectors.get_connection", unavailable)

    with pytest.raises(SystemExit) as exc:
        main(["detect"])
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "não foi possível conectar ao PostgreSQL" in err
    assert "Traceback" not in err
