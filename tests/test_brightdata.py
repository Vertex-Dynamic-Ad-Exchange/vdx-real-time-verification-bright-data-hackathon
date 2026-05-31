from unittest.mock import MagicMock, patch

import httpx
import pytest

import brightdata


def test_trigger_scrape_happy(monkeypatch):
    monkeypatch.setenv("BRIGHTDATA_API_KEY", "key")
    monkeypatch.setenv("BRIGHTDATA_COLLECTOR_ID", "c_abc")
    fake = MagicMock()
    fake.json.return_value = {"snapshot_id": "snap-1"}
    fake.raise_for_status = MagicMock()
    with patch("httpx.post", return_value=fake) as mock_post:
        out = brightdata.trigger_scrape("https://example.com", "scan-xyz")
    assert out == "snap-1"
    args, kwargs = mock_post.call_args
    assert args[0] == "https://api.brightdata.com/dca/trigger"
    assert kwargs["params"]["collector"] == "c_abc"
    assert kwargs["params"]["queue_next"] == 1
    assert kwargs["headers"]["Authorization"] == "Bearer key"
    assert kwargs["json"] == [{"url": "https://example.com", "scan_id": "scan-xyz"}]
    assert kwargs["timeout"] == 10.0


def test_trigger_scrape_timeout(monkeypatch):
    monkeypatch.setenv("BRIGHTDATA_API_KEY", "key")
    monkeypatch.setenv("BRIGHTDATA_COLLECTOR_ID", "c_abc")
    with patch("httpx.post", side_effect=httpx.TimeoutException("boom")):
        with pytest.raises(httpx.TimeoutException):
            brightdata.trigger_scrape("https://example.com", "scan-xyz")


def test_trigger_scrape_http_error(monkeypatch):
    monkeypatch.setenv("BRIGHTDATA_API_KEY", "key")
    monkeypatch.setenv("BRIGHTDATA_COLLECTOR_ID", "c_abc")
    fake = MagicMock()
    fake.raise_for_status.side_effect = httpx.HTTPStatusError(
        "500", request=MagicMock(), response=MagicMock()
    )
    with patch("httpx.post", return_value=fake):
        with pytest.raises(httpx.HTTPStatusError):
            brightdata.trigger_scrape("https://example.com", "scan-xyz")
