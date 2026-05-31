import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import analyzers


# --- compute_risk_score ---


def test_compute_risk_score_empty():
    assert analyzers.compute_risk_score([]) == (0, "clean")


def test_compute_risk_score_mixed():
    sigs = [{"severity": "low"}, {"severity": "low"}, {"severity": "medium"}]
    score, tier = analyzers.compute_risk_score(sigs)
    assert score == 25
    assert tier == "suspicious"


def test_compute_risk_score_high_floor():
    score, tier = analyzers.compute_risk_score([{"severity": "high"}])
    assert score == 60
    assert tier == "high_risk"


# --- analyze_ad_slots ---


def test_analyze_ad_slots_clean():
    dom = [
        {
            "slot_id": "a",
            "bbox": {"x": 0, "y": 0, "width": 300, "height": 250},
            "opacity": 1,
            "display": "block",
            "visibility": "visible",
        },
        {
            "slot_id": "b",
            "bbox": {"x": 400, "y": 0, "width": 300, "height": 250},
            "opacity": 1,
            "display": "block",
            "visibility": "visible",
        },
    ]
    assert analyzers.analyze_ad_slots(dom) == []


def test_analyze_ad_slots_all_flags():
    dom = [
        {
            "slot_id": "inv",
            "bbox": {"x": 0, "y": 0, "width": 300, "height": 250},
            "opacity": 0,
            "display": "block",
            "visibility": "visible",
        },
        {
            "slot_id": "px",
            "bbox": {"x": 0, "y": 0, "width": 1, "height": 1},
            "opacity": 1,
            "display": "block",
            "visibility": "visible",
        },
    ]
    out = analyzers.analyze_ad_slots(dom)
    types = sorted(s["type"] for s in out)
    assert "invisible_ad" in types
    assert "pixel_stuffing" in types
    assert types.count("ad_stacking") == 2


def test_analyze_ad_slots_malformed_skipped():
    dom = [{"slot_id": "broken"}, {"slot_id": None, "bbox": {}}]
    assert analyzers.analyze_ad_slots(dom) == []


def test_analyze_ad_slots_parsed_shape_clean():
    dom = [{"slot_id": "a", "width_attr": 300, "height_attr": 250}]
    assert analyzers.analyze_ad_slots(dom) == []


def test_analyze_ad_slots_parsed_opacity_string():
    dom = [
        {
            "slot_id": "hidden",
            "width_attr": 300,
            "height_attr": 250,
            "opacity": "0",
        }
    ]
    out = analyzers.analyze_ad_slots(dom)
    assert any(s["type"] == "invisible_ad" for s in out)


def test_analyze_ad_slots_parsed_no_stacking_false_positive():
    dom = [
        {"slot_id": "a", "width_attr": 300, "height_attr": 250},
        {"slot_id": "b", "width_attr": 300, "height_attr": 250},
    ]
    out = analyzers.analyze_ad_slots(dom)
    assert not any(s["type"] == "ad_stacking" for s in out)


# --- analyze_redirects ---


def test_analyze_redirects_clean():
    chain = [
        {
            "requested_url": "https://a.com/",
            "url": "https://a.com/",
            "latency_ms": 500,
        },
        {
            "final_url": "https://a.com/page",
            "url": "https://a.com/page",
            "latency_ms": 500,
        },
    ]
    assert analyzers.analyze_redirects(chain, []) == []


def test_analyze_redirects_long_and_fast():
    chain = [{"url": f"https://h{i}.com/", "latency_ms": 500} for i in range(5)]
    chain[2]["latency_ms"] = 100
    out = analyzers.analyze_redirects(chain, [])
    types = sorted(s["type"] for s in out)
    assert "redirect_chain_long" in types
    assert "auto_redirect_fast" in types


def test_analyze_redirects_popunder_hijack():
    chain = [
        {"requested_url": "https://pub.com/article", "latency_ms": 400},
        {"final_url": "https://attacker.io/x", "latency_ms": 400},
    ]
    netlog = [{"name": "popads.net/loader", "initiator": "window.open"}]
    out = analyzers.analyze_redirects(chain, netlog)
    types = sorted(s["type"] for s in out)
    assert "popunder_detected" in types
    assert "click_hijack" in types


# --- async analyzer helpers ---


def _patch_async_client(resp=None, exc=None):
    fake_client = AsyncMock()
    fake_client.__aenter__.return_value = fake_client
    fake_client.__aexit__.return_value = None
    if exc is not None:
        fake_client.get = AsyncMock(side_effect=exc)
    else:
        fake_client.get = AsyncMock(return_value=resp)
    return patch("httpx.AsyncClient", return_value=fake_client)


# --- analyze_ads_txt ---


def test_analyze_ads_txt_happy():
    body = "google.com, pub-123, DIRECT\n# comment\nrubicon.com, 456, RESELLER, abc\n"
    resp = MagicMock(status_code=200, text=body)
    observed = [{"ssp_domain": "google.com", "seller_id": "pub-123"}]
    with _patch_async_client(resp=resp):
        out = asyncio.run(analyzers.analyze_ads_txt("pub.com", observed))
    assert out == []


def test_analyze_ads_txt_unauthorized():
    body = "google.com, pub-123, DIRECT\n"
    resp = MagicMock(status_code=200, text=body)
    observed = [{"ssp_domain": "shady.com", "seller_id": "999"}]
    with _patch_async_client(resp=resp):
        out = asyncio.run(analyzers.analyze_ads_txt("pub.com", observed))
    assert len(out) == 1
    assert out[0]["type"] == "unauthorized_seller"
    assert out[0]["severity"] == "high"


def test_analyze_ads_txt_missing():
    resp = MagicMock(status_code=404, text="")
    with _patch_async_client(resp=resp):
        out = asyncio.run(
            analyzers.analyze_ads_txt(
                "pub.com", [{"ssp_domain": "x", "seller_id": "y"}]
            )
        )
    assert len(out) == 1
    assert out[0]["type"] == "ads_txt_missing"
    assert out[0]["severity"] == "medium"


# --- analyze_ip ---


def test_analyze_ip_clean():
    resp = MagicMock(status_code=200)
    resp.json = lambda: {"org": "ATT Internet Services", "asn": "AS7018"}
    with _patch_async_client(resp=resp):
        out = asyncio.run(analyzers.analyze_ip("1.2.3.4"))
    assert out == []


def test_analyze_ip_datacenter():
    resp = MagicMock(status_code=200)
    resp.json = lambda: {
        "org": "Amazon Technologies Inc.",
        "asn": "AS16509",
        "asn_org": "AMAZON-02",
    }
    with _patch_async_client(resp=resp):
        out = asyncio.run(analyzers.analyze_ip("1.2.3.4"))
    assert len(out) == 1
    assert out[0]["type"] == "datacenter_ip"
    assert out[0]["severity"] == "high"


def test_analyze_ip_rate_limited():
    resp = MagicMock(status_code=429)
    with _patch_async_client(resp=resp):
        out = asyncio.run(analyzers.analyze_ip("1.2.3.4"))
    assert len(out) == 1
    assert out[0]["type"] == "ip_lookup_failed"
    assert out[0]["severity"] == "low"
