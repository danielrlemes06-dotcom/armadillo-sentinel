import pytest

from armadillo_sentinel.cli import _demo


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