import os

import httpx

TRIGGER_URL = "https://api.brightdata.com/dca/trigger"


def trigger_scrape(url: str, scan_id: str) -> str:
    api_key = os.getenv("BRIGHTDATA_API_KEY", "")
    collector_id = os.getenv("BRIGHTDATA_COLLECTOR_ID", "")
    resp = httpx.post(
        TRIGGER_URL,
        params={
            "collector": collector_id,
            "queue_next": 1,
        },
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json=[{"url": url, "scan_id": scan_id}],
        timeout=10.0,
    )
    resp.raise_for_status()
    data = resp.json()
    return data.get("snapshot_id") or data.get("collection_id") or ""
