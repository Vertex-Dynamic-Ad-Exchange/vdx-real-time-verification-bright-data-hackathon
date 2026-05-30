def test_post_scans_returns_id(client, stub_trigger):
    r = client.post("/scans", json={"url": "https://example.com"})
    assert r.status_code == 200
    assert "scan_id" in r.json()
    assert len(stub_trigger) == 1
    url, webhook = stub_trigger[0]
    assert url == "https://example.com/"
    assert webhook.endswith(f"/webhook/brightdata?scan_id={r.json()['scan_id']}")


def test_post_scans_malformed_url(client, stub_trigger):
    r = client.post("/scans", json={"url": "not-a-url"})
    assert r.status_code == 422
    assert len(stub_trigger) == 0


def test_get_scans_pending(client, stub_trigger):
    sid = client.post("/scans", json={"url": "https://example.com"}).json()["scan_id"]
    body = client.get(f"/scans/{sid}").json()
    assert body == {"status": "pending", "report": None}


def test_get_scans_not_found(client):
    assert client.get("/scans/does-not-exist").status_code == 404


def test_webhook_happy(client, stub_trigger, stub_analyzers):
    sid = client.post("/scans", json={"url": "https://example.com"}).json()["scan_id"]
    payload = {"final_url": "https://example.com", "ad_slots": []}
    r = client.post(f"/webhook/brightdata?scan_id={sid}", json=payload)
    assert r.status_code == 200
    body = client.get(f"/scans/{sid}").json()
    assert body["status"] == "complete"
    assert body["report"]["page_url"] == "https://example.com"
    assert body["report"]["risk_tier"] == "clean"


def test_webhook_idempotent(client, stub_trigger, stub_analyzers):
    sid = client.post("/scans", json={"url": "https://example.com"}).json()["scan_id"]
    r1 = client.post(
        f"/webhook/brightdata?scan_id={sid}", json={"final_url": "https://a.com"}
    )
    r2 = client.post(
        f"/webhook/brightdata?scan_id={sid}", json={"final_url": "https://b.com"}
    )
    assert r1.status_code == 200 and r2.status_code == 200
    body = client.get(f"/scans/{sid}").json()
    assert body["report"]["page_url"] == "https://b.com"


def test_webhook_unknown_scan(client):
    r = client.post("/webhook/brightdata?scan_id=bogus", json={"x": 1})
    assert r.status_code == 404
