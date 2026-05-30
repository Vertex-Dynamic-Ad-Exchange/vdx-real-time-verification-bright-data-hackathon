import importlib

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "test.db"
    monkeypatch.setenv("VDX_DB_PATH", str(db_path))
    monkeypatch.setenv("WEBHOOK_BASE_URL", "http://test")
    monkeypatch.setenv("BRIGHTDATA_API_KEY", "test-key")
    monkeypatch.setenv("BRIGHTDATA_DATASET_ID", "test-dataset")
    import main

    importlib.reload(main)
    return TestClient(main.app)


@pytest.fixture
def stub_trigger(monkeypatch):
    import brightdata

    calls = []

    def fake(url, webhook_url):
        calls.append((url, webhook_url))
        return "fake-job-id"

    monkeypatch.setattr(brightdata, "trigger_scrape", fake)
    return calls


@pytest.fixture
def stub_analyzers(monkeypatch):
    import analyzers

    async def fake(payload):
        return {
            "page_url": payload.get("final_url"),
            "signals": [],
            "fraud_signal_counts": {},
            "risk_score": 0,
            "risk_tier": "clean",
        }

    monkeypatch.setattr(analyzers, "run_analyzers", fake)
