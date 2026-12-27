"""Keep tests away from the user's real verdict memory and KEV/EPSS cache."""
import pytest


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("THREATFLOW_MEMORY", str(tmp_path / "verdicts.json"))
    monkeypatch.setenv("THREATFLOW_CACHE", str(tmp_path / "cache"))
