"""Zero-knowledge E2EE relay for WowMessageWow.

The server NEVER sees plaintext: no messages, group names, voice notes, filenames,
or media. It only routes/stores opaque ciphertext envelopes addressed by public key
IDs and temporary encrypted binary blobs that are deleted once every intended
recipient acknowledges download.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Set

from fastapi import FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, StreamingResponse

SERVER_DIR = Path(__file__).resolve().parent
DB_PATH = SERVER_DIR / "relay.db"
BLOBS_DIR = SERVER_DIR / "blobs"
BLOBS_DIR.mkdir(parents=True, exist_ok=True)
MAX_BLOB_BYTES = 100 * 1024 * 1024  # 100 MB
CHUNK_SIZE = 64 * 1024              # 64 KB streaming chunks

_db_lock = asyncio.Lock()
_connections: Dict[str, Set[WebSocket]] = {}

app = FastAPI(title="WowMessageWow Zero-Knowledge Relay", version="1.0")


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
with db() as _c:
    try: _c.execute("ALTER TABLE public_keys ADD COLUMN vnum TEXT DEFAULT ''")
    except Exception: pass -> None:
    with db() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS envelopes (
                   id TEXT PRIMARY KEY,
                   recipient_id TEXT NOT NULL,
                   sender_id TEXT NOT NULL,
                   ciphertext BLOB NOT NULL,
                   created_at REAL NOT NULL
               )"""
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_env_recipient ON envelopes(recipient_id)")
        conn.execute(
            """CREATE TABLE IF NOT EXISTS blob_meta (
                   blob_id TEXT PRIMARY KEY,
                   size INTEGER NOT NULL,
                   uploader_id TEXT NOT NULL,
                   recipients TEXT NOT NULL,
                   created_at REAL NOT NULL
               )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS blob_acks (
                   blob_id TEXT NOT NULL,
                   recipient_id TEXT NOT NULL,
                   PRIMARY KEY (blob_id, recipient_id)
               )"""
        )
        # Public key directory only (public X25519 + Ed25519 keys; zero plaintext identities/messages)
        conn.execute(
            """CREATE TABLE IF NOT EXISTS public_keys (
                   key_id TEXT PRIMARY KEY,
                   xpub TEXT NOT NULL,
                   epk TEXT NOT NULL,
                   vnum TEXT DEFAULT "",
                   updated_at REAL NOT NULL
               )"""
        )


init_db()
with db() as _c:
    try: _c.execute("ALTER TABLE public_keys ADD COLUMN vnum TEXT DEFAULT ''")
    except Exception: pass


def _cleanup_expired_blobs() -> None:
    """Defensive cleanup for blobs older than 7 days (e.g. recipient never came online)."""
    cutoff = time.time() - 7 * 24 * 3600
    with db() as conn:
        stale = conn.execute(
            "SELECT blob_id FROM blob_meta WHERE created_at < ?", (cutoff,)
        ).fetchall()
        for row in stale:
            blob_id = row["blob_id"]
            (BLOBS_DIR / f"{blob_id}.enc").unlink(missing_ok=True)
            conn.execute("DELETE FROM blob_acks WHERE blob_id = ?", (blob_id,))
            conn.execute("DELETE FROM blob_meta WHERE blob_id = ?", (blob_id,))


@app.get("/health")
async def health() -> Dict[str, Any]:
    return {"status": "ok", "mode": "zero-knowledge", "max_blob_bytes": MAX_BLOB_BYTES}


async def _deliver(recipient_id: str, payload: Dict[str, Any]) -> bool:
    """Send to all live sockets for a public key ID. Returns True if delivered online."""
    sockets = list(_connections.get(recipient_id, set()))
    delivered = False
    for ws in sockets:
        try:
            await ws.send_json(payload)
            delivered = True
        except Exception:
            _connections.get(recipient_id, set()).discard(ws)
    return delivered


def _queue_envelope(recipient_id: str, sender_id: str, ciphertext: str) -> None:
    with db() as conn:
        conn.execute(
            "INSERT INTO envelopes (id, recipient_id, sender_id, ciphertext, created_at) VALUES (?,?,?,?,?)",
            (str(uuid.uuid4()), recipient_id, sender_id, ciphertext, time.time()),
        )


def _drain_queue(recipient_id: str) -> List[Dict[str, Any]]:
    with db() as conn:
        rows = conn.execute(
            "SELECT id, sender_id, ciphertext FROM envelopes WHERE recipient_id = ? ORDER BY created_at",
            (recipient_id,),
        ).fetchall()
        if rows:
            conn.execute("DELETE FROM envelopes WHERE recipient_id = ?", (recipient_id,))
    return [
        {"type": "envelope", "id": r["id"], "sender": r["sender_id"], "ciphertext": r["ciphertext"]}
        for r in rows
    ]


@app.post("/api/envelopes")
async def post_envelope(payload: Dict[str, Any]) -> JSONResponse:
    """HTTP fallback for sending opaque envelopes when the WebSocket is briefly offline."""
    ciphertext = payload.get("ciphertext")
    recipients = payload.get("recipients") or []
    sender = payload.get("sender") or ""
    if not isinstance(ciphertext, str) or len(ciphertext) > 2 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Invalid ciphertext")
    if not isinstance(recipients, list) or not recipients:
        raise HTTPException(status_code=400, detail="Recipients required")
    env = {"type": "envelope", "sender": sender, "ciphertext": ciphertext, "recipients": recipients}
    for recipient in set(str(r) for r in recipients[:64]):
        if recipient == sender:
            continue
        if not await _deliver(recipient, env):
            _queue_envelope(recipient, sender, ciphertext)
    return JSONResponse({"status": "accepted", "recipients": len(recipients)})


def _vnum_for(epk: str, key_id: str) -> str:
    import hashlib
    h = hashlib.sha256((epk or key_id).encode()).digest()
    num = (int.from_bytes(h[:8], "big") % 9000000000) + 1000000000
    return str(num)

@app.post("/api/keys")
async def publish_public_key(payload: Dict[str, str]) -> JSONResponse:
    key_id = payload.get("key_id", "").strip()
    xpub = payload.get("xpub", "").strip()
    epk = payload.get("epk", "").strip()
    if not (key_id.startswith("wmw_") and len(xpub) == 64 and len(epk) == 64):
        raise HTTPException(status_code=400, detail="Invalid public key bundle")
    vnum = "".join(c for c in payload.get("vnum", "") if c.isdigit()) or _vnum_for(epk, key_id)
    with db() as conn:
        conn.execute(
            """INSERT INTO public_keys (key_id, xpub, epk, vnum, updated_at) VALUES (?,?,?,?,?)
               ON CONFLICT(key_id) DO UPDATE SET xpub=excluded.xpub, epk=excluded.epk, vnum=excluded.vnum, updated_at=excluded.updated_at""",
            (key_id, xpub, epk, vnum, time.time()),
        )
    return JSONResponse({"status": "ok", "key_id": key_id, "vnum": vnum})

@app.get("/api/number/{vnum}")
async def get_by_virtual_number(vnum: str) -> JSONResponse:
    digits = "".join(c for c in vnum if c.isdigit())
    with db() as conn:
        row = conn.execute(
            "SELECT key_id, xpub, epk, vnum FROM public_keys WHERE vnum = ?", (digits,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Virtual number not found")
    return JSONResponse(dict(row))


@app.get("/api/keys/{key_id}")
async def get_public_key(key_id: str) -> JSONResponse:
    with db() as conn:
        row = conn.execute(
            "SELECT key_id, xpub, epk FROM public_keys WHERE key_id = ?", (key_id,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Public key bundle not found")
    return JSONResponse(dict(row))


@app.websocket("/ws/{public_key_id}")
async def websocket_endpoint(ws: WebSocket, public_key_id: str) -> None:
    await ws.accept()
    _connections.setdefault(public_key_id, set()).add(ws)
    try:
        # Offline queue delivery on reconnect, before live traffic
        for envelope in _drain_queue(public_key_id):
            await ws.send_json(envelope)
        await ws.send_json({"type": "ready", "key_id": public_key_id})

        while True:
            raw = await ws.receive_text()
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if msg.get("type") == "ping":
                await ws.send_json({"type": "pong"})
                continue
            if msg.get("type") == "envelope":
                ciphertext = msg.get("ciphertext")
                recipients = msg.get("recipients") or []
                sender = msg.get("sender") or public_key_id
                if not isinstance(ciphertext, str) or not isinstance(recipients, list) or not recipients:
                    continue
                # Cap envelope size (base64 of ciphertext)
                if len(ciphertext) > 2 * 1024 * 1024:
                    continue
                env = {
                    "type": "envelope",
                    "sender": sender,
                    "ciphertext": ciphertext,
                    "recipients": recipients,
                }
                # Per-recipient delivery: each recipient gets the same opaque envelope;
                # the client has already encrypted a per-recipient key wrapper inside it.
                for recipient in set(str(r) for r in recipients[:64]):
                    if recipient == public_key_id:
                        continue
                    if not await _deliver(recipient, env):
                        _queue_envelope(recipient, sender, ciphertext)
    except WebSocketDisconnect:
        pass
    finally:
        _connections.get(public_key_id, set()).discard(ws)


@app.post("/api/blobs")
async def upload_blob(
    request: Request,
    x_wmw_recipients: str = Header(default=""),
    x_wmw_uploader: str = Header(default=""),
) -> JSONResponse:
    recipients = [r.strip() for r in x_wmw_recipients.split(",") if r.strip()][:64]
    if not recipients:
        raise HTTPException(status_code=400, detail="X-WMW-Recipients header is required")
    blob_id = uuid.uuid4().hex
    path = BLOBS_DIR / f"{blob_id}.enc"
    total = 0
    try:
        with open(path, "wb") as out:
            async for chunk in request.stream():
                total += len(chunk)
                if total > MAX_BLOB_BYTES:
                    raise HTTPException(status_code=413, detail="Blob exceeds 100 MB")
                out.write(chunk)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    with db() as conn:
        conn.execute(
            "INSERT INTO blob_meta (blob_id, size, uploader_id, recipients, created_at) VALUES (?,?,?,?,?)",
            (blob_id, total, x_wmw_uploader, json.dumps(recipients), time.time()),
        )
    return JSONResponse({"blob_id": blob_id, "size": total, "recipients": len(recipients)})


@app.get("/api/blobs/{blob_id}")
async def download_blob(blob_id: str) -> StreamingResponse:
    path = BLOBS_DIR / f"{blob_id}.enc"
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Blob not found or already deleted")

    def chunks():
        with open(path, "rb") as f:
            while True:
                data = f.read(CHUNK_SIZE)
                if not data:
                    break
                yield data

    return StreamingResponse(chunks(), media_type="application/octet-stream")


@app.post("/api/blobs/{blob_id}/ack")
async def ack_blob(blob_id: str, x_wmw_key_id: str = Header(default="")) -> JSONResponse:
    """Acknowledge download; delete the encrypted .enc file once all recipients ACK."""
    if not x_wmw_key_id:
        raise HTTPException(status_code=400, detail="X-WMW-Key-Id header is required")
    async with _db_lock:
        with db() as conn:
            row = conn.execute(
                "SELECT recipients FROM blob_meta WHERE blob_id = ?", (blob_id,)
            ).fetchone()
            if row is None:
                return JSONResponse({"status": "already_deleted"})
            recipients = set(json.loads(row["recipients"]))
            conn.execute(
                "INSERT OR IGNORE INTO blob_acks (blob_id, recipient_id) VALUES (?,?)",
                (blob_id, x_wmw_key_id),
            )
            acked = {
                r["recipient_id"]
                for r in conn.execute(
                    "SELECT recipient_id FROM blob_acks WHERE blob_id = ?", (blob_id,)
                )
            }
            done = recipients.issubset(acked)
            if done:
                (BLOBS_DIR / f"{blob_id}.enc").unlink(missing_ok=True)
                conn.execute("DELETE FROM blob_acks WHERE blob_id = ?", (blob_id,))
                conn.execute("DELETE FROM blob_meta WHERE blob_id = ?", (blob_id,))
    return JSONResponse({"status": "deleted" if done else "acked", "acks": len(acked)})


@app.on_event("startup")
async def startup() -> None:
    _cleanup_expired_blobs()
