import os

import httpx

TRIGGER_URL = "https://api.brightdata.com/datasets/v3/trigger"


def trigger_scrape(url: str, webhook_url: str) -> str:
    api_key = os.getenv("BRIGHTDATA_API_KEY", "")
    dataset_id = os.getenv("BRIGHTDATA_DATASET_ID", "")
    resp = httpx.post(
        TRIGGER_URL,
        params={
            "dataset_id": dataset_id,
            "endpoint": webhook_url,
            "format": "json",
            "include_errors": "true",
        },
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json=[{"url": url}],
        timeout=10.0,
    )
    resp.raise_for_status()
    data = resp.json()
    return data.get("snapshot_id") or data.get("collection_id") or ""
