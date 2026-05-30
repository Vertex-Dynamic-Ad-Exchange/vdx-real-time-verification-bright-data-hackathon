from unittest.mock import MagicMock, patch

import httpx
import pytest

import brightdata


def test_trigger_scrape_happy(monkeypatch):
    monkeypatch.setenv("BRIGHTDATA_API_KEY", "key")
    monkeypatch.setenv("BRIGHTDATA_DATASET_ID", "ds123")
    fake = MagicMock()
    fake.json.return_value = {"snapshot_id": "snap-1"}
    fake.raise_for_status = MagicMock()
    with patch("httpx.post", return_value=fake) as mock_post:
        out = brightdata.trigger_scrape("https://example.com", "https://hook/x")
    assert out == "snap-1"
    _, kwargs = mock_post.call_args
    assert kwargs["params"]["dataset_id"] == "ds123"
    assert kwargs["params"]["endpoint"] == "https://hook/x"
    assert kwargs["headers"]["Authorization"] == "Bearer key"
    assert kwargs["json"] == [{"url": "https://example.com"}]
    assert kwargs["timeout"] == 10.0


def test_trigger_scrape_timeout(monkeypatch):
    monkeypatch.setenv("BRIGHTDATA_API_KEY", "key")
    monkeypatch.setenv("BRIGHTDATA_DATASET_ID", "ds123")
    with patch("httpx.post", side_effect=httpx.TimeoutException("boom")):
        with pytest.raises(httpx.TimeoutException):
            brightdata.trigger_scrape("https://example.com", "https://hook")


def test_trigger_scrape_http_error(monkeypatch):
    monkeypatch.setenv("BRIGHTDATA_API_KEY", "key")
    monkeypatch.setenv("BRIGHTDATA_DATASET_ID", "ds123")
    fake = MagicMock()
    fake.raise_for_status.side_effect = httpx.HTTPStatusError(
        "500", request=MagicMock(), response=MagicMock()
    )
    with patch("httpx.post", return_value=fake):
        with pytest.raises(httpx.HTTPStatusError):
            brightdata.trigger_scrape("https://example.com", "https://hook")
