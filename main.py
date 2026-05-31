import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, HttpUrl

import analyzers
import brightdata

load_dotenv()
DB_PATH = os.getenv("VDX_DB_PATH", "vdx.db")


def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans(
                id TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reports(
                scan_id TEXT PRIMARY KEY,
                json_blob TEXT NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            );
            """
        )
        conn.commit()


init_db()
os.makedirs("static", exist_ok=True)

app = FastAPI()
app.mount("/static", StaticFiles(directory="static"), name="static")


class ScanRequest(BaseModel):
    url: HttpUrl


@app.get("/")
def index():
    path = os.path.join("static", "index.html")
    if os.path.isfile(path):
        return FileResponse(path)
    return PlainTextResponse("VDX backend running. POST /scans to begin.")


@app.post("/scans")
def post_scans(req: ScanRequest):
    scan_id = uuid.uuid4().hex
    now = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO scans(id, url, status, created_at) VALUES (?, ?, ?, ?)",
            (scan_id, str(req.url), "pending", now),
        )
        conn.commit()
    brightdata.trigger_scrape(str(req.url), scan_id)
    return {"scan_id": scan_id}


def _record(payload):
    return payload[0] if isinstance(payload, list) and payload else payload


def _resolve_scan_id(scan_id_query, payload):
    if scan_id_query:
        return scan_id_query
    rec = _record(payload)
    if isinstance(rec, dict):
        return rec.get("scan_id")
    return None


async def _process_webhook(scan_id, payload):
    if not scan_id:
        return {"ok": True, "noop": "missing scan_id"}
    with get_conn() as conn:
        row = conn.execute("SELECT id FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return {"ok": True, "noop": "unknown scan_id"}
        try:
            report = await analyzers.run_analyzers(_record(payload))
            conn.execute(
                """INSERT INTO reports(scan_id, json_blob) VALUES(?, ?)
                   ON CONFLICT(scan_id) DO UPDATE SET json_blob = excluded.json_blob""",
                (scan_id, json.dumps(report)),
            )
            conn.execute(
                "UPDATE scans SET status = ? WHERE id = ?", ("complete", scan_id)
            )
        except HTTPException:
            raise
        except Exception:
            conn.execute("UPDATE scans SET status = ? WHERE id = ?", ("error", scan_id))
        conn.commit()
    return {"ok": True}


@app.post("/webhook/brightdata")
async def webhook(request: Request, scan_id: str | None = None):
    payload = await request.json()
    return await _process_webhook(_resolve_scan_id(scan_id, payload), payload)


@app.post("/")
async def webhook_root(request: Request):
    payload = await request.json()
    return await _process_webhook(_resolve_scan_id(None, payload), payload)


@app.get("/scans/{scan_id}")
def get_scan(scan_id: str):
    with get_conn() as conn:
        scan = conn.execute(
            "SELECT status FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        if scan is None:
            raise HTTPException(status_code=404, detail="unknown scan_id")
        rep = conn.execute(
            "SELECT json_blob FROM reports WHERE scan_id = ?", (scan_id,)
        ).fetchone()
    report = json.loads(rep["json_blob"]) if rep else None
    return {"status": scan["status"], "report": report}
