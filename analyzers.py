import re
from urllib.parse import urlparse

import httpx

SEVERITY_WEIGHTS = {"low": 5, "medium": 15, "high": 30}
DATACENTER_RE = re.compile(r"Amazon|Google Cloud|DigitalOcean|OVH", re.I)
POPUNDER_DOMAIN_HINTS = ("popunder", "popads", "propellerads")
HIGH_SEVERITY_FLOOR = 60


async def analyze_ads_txt(domain, observed_sellers):
    try:
        async with httpx.AsyncClient(timeout=5, follow_redirects=True) as client:
            resp = await client.get(f"https://{domain}/ads.txt")
    except (httpx.HTTPError, httpx.TimeoutException):
        return [
            {
                "type": "ads_txt_missing",
                "severity": "medium",
                "evidence": {"reason": "fetch_failed", "domain": domain},
            }
        ]
    if resp.status_code != 200 or not resp.text.strip():
        return [
            {
                "type": "ads_txt_missing",
                "severity": "medium",
                "evidence": {"status": resp.status_code, "domain": domain},
            }
        ]

    authorized = set()
    for raw in resp.text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 3:
            authorized.add((parts[0].lower(), parts[1]))

    signals = []
    for seller in observed_sellers:
        key = (
            (seller.get("ssp_domain") or "").lower(),
            seller.get("seller_id") or "",
        )
        if key not in authorized:
            signals.append(
                {
                    "type": "unauthorized_seller",
                    "severity": "high",
                    "evidence": dict(seller),
                }
            )
    return signals


def analyze_ad_slots(dom_snapshot):
    signals = []
    valid = []

    for slot in dom_snapshot:
        slot_id = slot.get("slot_id")
        if slot_id is None:
            continue
        bbox = slot.get("bbox")
        has_bbox = isinstance(bbox, dict)
        if has_bbox:
            try:
                x = float(bbox["x"])
                y = float(bbox["y"])
                w = float(bbox["width"])
                h = float(bbox["height"])
            except (KeyError, TypeError, ValueError):
                continue
        elif slot.get("width_attr") is not None or slot.get("height_attr") is not None:
            try:
                w = float(slot.get("width_attr") or 0)
                h = float(slot.get("height_attr") or 0)
            except (TypeError, ValueError):
                continue
            x = y = 0.0
        else:
            continue

        opacity_raw = slot.get("opacity")
        try:
            opacity = float(opacity_raw) if opacity_raw not in (None, "") else None
        except (TypeError, ValueError):
            opacity = None

        invisible = (
            opacity == 0
            or slot.get("display") == "none"
            or slot.get("visibility") == "hidden"
            or x + w <= 0
            or y + h <= 0
        )
        if invisible:
            signals.append(
                {
                    "type": "invisible_ad",
                    "severity": "high",
                    "evidence": {
                        "slot_id": slot_id,
                        "bbox": bbox,
                        "opacity": slot.get("opacity"),
                        "display": slot.get("display"),
                        "visibility": slot.get("visibility"),
                    },
                }
            )
        if w < 2 or h < 2:
            signals.append(
                {
                    "type": "pixel_stuffing",
                    "severity": "medium",
                    "evidence": {"slot_id": slot_id, "width": w, "height": h},
                }
            )
        valid.append((slot_id, x, y, w, h, has_bbox))

    for i, (id1, x1, y1, w1, h1, hb1) in enumerate(valid):
        if not hb1:
            continue
        stacked = []
        for j, (id2, x2, y2, w2, h2, hb2) in enumerate(valid):
            if i == j or not hb2:
                continue
            if not (x1 + w1 <= x2 or x2 + w2 <= x1 or y1 + h1 <= y2 or y2 + h2 <= y1):
                stacked.append(id2)
        if stacked:
            signals.append(
                {
                    "type": "ad_stacking",
                    "severity": "high",
                    "evidence": {"slot_id": id1, "stacked_with": stacked},
                }
            )
    return signals


def analyze_redirects(redirect_chain, network_log):
    signals = []

    if len(redirect_chain) > 3:
        signals.append(
            {
                "type": "redirect_chain_long",
                "severity": "medium",
                "evidence": {"length": len(redirect_chain)},
            }
        )

    for hop in redirect_chain:
        latency = hop.get("latency_ms")
        if isinstance(latency, (int, float)) and latency < 300:
            signals.append(
                {
                    "type": "auto_redirect_fast",
                    "severity": "high",
                    "evidence": {"latency_ms": latency, "url": hop.get("url")},
                }
            )

    for entry in network_log:
        name = (entry.get("name") or "").lower()
        initiator = (entry.get("initiator") or "").lower()
        haystack = f"{name} {initiator}"
        if "window.open" in haystack or any(d in name for d in POPUNDER_DOMAIN_HINTS):
            signals.append(
                {
                    "type": "popunder_detected",
                    "severity": "high",
                    "evidence": {
                        "name": entry.get("name"),
                        "initiator": entry.get("initiator"),
                    },
                }
            )
            break

    if len(redirect_chain) >= 2:
        first = redirect_chain[0]
        last = redirect_chain[-1]
        first_url = first.get("requested_url") or first.get("url") or ""
        last_url = last.get("final_url") or last.get("url") or ""
        first_host = urlparse(first_url).hostname if first_url else None
        last_host = urlparse(last_url).hostname if last_url else None
        if (
            first_host
            and last_host
            and first_host != last_host
            and not first.get("user_gesture")
        ):
            signals.append(
                {
                    "type": "click_hijack",
                    "severity": "medium",
                    "evidence": {"from": first_url, "to": last_url},
                }
            )
    return signals


async def analyze_ip(serving_ip):
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            resp = await client.get(f"https://ipapi.co/{serving_ip}/json")
    except (httpx.HTTPError, httpx.TimeoutException):
        return [
            {
                "type": "ip_lookup_failed",
                "severity": "low",
                "evidence": {"reason": "fetch_failed", "ip": serving_ip},
            }
        ]
    if resp.status_code != 200:
        return [
            {
                "type": "ip_lookup_failed",
                "severity": "low",
                "evidence": {"status": resp.status_code, "ip": serving_ip},
            }
        ]
    data = resp.json()
    org = data.get("org") or ""
    if DATACENTER_RE.search(org):
        return [
            {
                "type": "datacenter_ip",
                "severity": "high",
                "evidence": {
                    "asn": data.get("asn"),
                    "asn_org": data.get("asn_org"),
                    "org": org,
                },
            }
        ]
    return []


def compute_risk_score(signals):
    score = sum(SEVERITY_WEIGHTS.get(s.get("severity"), 0) for s in signals)
    score = max(0, min(100, score))
    if any(s.get("severity") == "high" for s in signals):
        score = max(score, HIGH_SEVERITY_FLOOR)

    if score >= 80:
        tier = "confirmed_fraud"
    elif score >= 50:
        tier = "high_risk"
    elif score >= 20:
        tier = "suspicious"
    else:
        tier = "clean"
    return score, tier


async def run_analyzers(payload):
    page_url = payload.get("final_url")
    domain = (urlparse(page_url).hostname or "") if page_url else ""

    signals = []
    if domain and payload.get("observed_sellers"):
        signals.extend(await analyze_ads_txt(domain, payload["observed_sellers"]))
    signals.extend(analyze_ad_slots(payload.get("ad_slots", [])))
    signals.extend(
        analyze_redirects(
            payload.get("redirect_chain", []),
            payload.get("network_log", []),
        )
    )
    serving_ip = payload.get("serving_ip")
    if serving_ip:
        signals.extend(await analyze_ip(serving_ip))

    score, tier = compute_risk_score(signals)
    counts = {}
    for s in signals:
        counts[s["type"]] = counts.get(s["type"], 0) + 1

    return {
        "page_url": page_url,
        "signals": signals,
        "fraud_signal_counts": counts,
        "risk_score": score,
        "risk_tier": tier,
    }
