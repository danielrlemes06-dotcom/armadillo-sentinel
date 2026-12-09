from pathlib import Path

from streamlit.testing.v1 import AppTest

from armadillo_sentinel.cli import _demo

DASHBOARD = Path(__file__).resolve().parent.parent / "src" / "armadillo_sentinel" / "dashboard.py"


def test_dashboard_renders_with_sample_data(db):
    _demo()

    at = AppTest.from_file(str(DASHBOARD), default_timeout=60)
    at.run()

    assert not at.exception
    assert any("Armadillo Sentinel" in title.value for title in at.title)
    assert any(metric.value == "9" for metric in at.metric)
    assert "Senhas mais tentadas (mascaradas)" in [s.value for s in at.subheader]
