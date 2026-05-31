from pathlib import Path

STATIC = Path("static")


def test_index_serves_html(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    body = r.text
    for fragment in (
        'id="url-input"',
        'id="scan-btn"',
        'id="status-pill"',
        'id="report"',
        "cdn.tailwindcss.com",
        "/static/app.js",
    ):
        assert fragment in body, f"index.html missing: {fragment}"


def test_index_report_hidden_by_default(client):
    body = client.get("/").text
    assert 'id="report"' in body
    report_idx = body.index('id="report"')
    window = body[max(0, report_idx - 200) : report_idx + 200]
    assert "hidden" in window, "report container must default to hidden"


def test_app_js_served(client):
    r = client.get("/static/app.js")
    assert r.status_code == 200
    assert "javascript" in r.headers["content-type"].lower()


def test_app_js_polls_scans_endpoint():
    js = (STATIC / "app.js").read_text()
    assert "/scans" in js, "app.js must POST to /scans"
    assert "setInterval" in js, "app.js must poll with setInterval"
    assert "2000" in js, "poll interval must be 2000ms (plan.md:16)"
    assert "clearInterval" in js, "app.js must clearInterval to avoid stacked polls"


def test_app_js_covers_all_risk_tiers():
    js = (STATIC / "app.js").read_text()
    for tier in ("clean", "suspicious", "high_risk", "confirmed_fraud"):
        assert tier in js, f"app.js missing risk_tier handling for '{tier}'"


def test_app_js_soft_timeout_and_defensive_guards():
    js = (STATIC / "app.js").read_text()
    assert "120000" in js, "app.js must implement the 120s soft timeout"
    assert "?." in js, "app.js must use optional chaining (?.) for sparse reports"
