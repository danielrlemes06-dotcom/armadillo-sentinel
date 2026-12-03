from armadillo_sentinel.cli import _demo
from armadillo_sentinel.db import get_connection


def test_demo_returns_alert_count(db):
    """demo() importa samples, roda detectores e retorna total de alertas."""
    total = _demo()
    # Com os samples atuais: 2 brute_force, 4 suspicious_ip, 1 odd_hour, 2 honeypot_intrusion
    assert total == 9


def test_demo_is_idempotent(db):
    """Rodar demo duas vezes não duplica alertas."""
    total1 = _demo()
    total2 = _demo()
    assert total1 == total2 == 9


def test_demo_prints_summary(capsys, db):
    """demo() imprime resumo com contadores por tipo."""
    _demo()
    out = capsys.readouterr().out
    assert "ARMADILLO SENTINEL DEMO" in out
    assert "brute_force:" in out
    assert "suspicious_ip:" in out
    assert "odd_hour:" in out
    assert "honeypot_intrusion:" in out
    assert "Total: 9" in out


def test_demo_does_not_pollute_real_tables(db):
    """O demo escreve no schema de teste, não no schema public real."""
    # Conta linhas reais ANTES
    real_conn = get_connection()
    with real_conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM log_events")
        real_events_before = cur.fetchone()[0]
        cur.execute("SELECT count(*) FROM alerts")
        real_alerts_before = cur.fetchone()[0]
    real_conn.close()

    _demo()

    # Conta linhas reais DEPOIS
    real_conn = get_connection()
    with real_conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM log_events")
        real_events_after = cur.fetchone()[0]
        cur.execute("SELECT count(*) FROM alerts")
        real_alerts_after = cur.fetchone()[0]
    real_conn.close()

    # As tabelas reais não devem ter ganhado linhas
    assert real_events_after == real_events_before, (
        f"log_events real ganhou {real_events_after - real_events_before} linhas "
        f"(era {real_events_before}, ficou {real_events_after})"
    )
    assert real_alerts_after == real_alerts_before, (
        f"alerts real ganhou {real_alerts_after - real_alerts_before} linhas "
        f"(era {real_alerts_before}, ficou {real_alerts_after})"
    )

    # Verifica que o schema de teste recebeu os dados
    test_conn = get_connection()
    with test_conn.cursor() as cur:
        cur.execute("SET search_path TO sentinel_test")
        cur.execute("SELECT count(*) FROM log_events")
        test_events = cur.fetchone()[0]
        cur.execute("SELECT count(*) FROM alerts")
        test_alerts = cur.fetchone()[0]
    test_conn.close()
    assert test_events > 0, "schema de teste deveria ter eventos"
    assert test_alerts == 9, f"schema de teste deveria ter 9 alertas, tem {test_alerts}"