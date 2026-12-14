"""教材用の模擬回線サービス（main ブランチ：脆弱構成）。

回線の登録と発信要求を HTTP で受け付け、表に記録するだけの模擬。実在の電話網・通信規約・番号は扱わない。
接続元は TCP の相手アドレス（request.client.host）で判定する。PBX_HOST の名前で引けるアドレスなら
テナントの構内交換機（pbx-host）、それ以外（ゲートウェイ経由の外部サーバなど）は external とみなす。
"""
import hmac
import os
import re
import secrets
import socket

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

SERVICE = "jusnity-voice-carrier-sim"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
PBX_HOST = os.environ.get("PBX_HOST", "console")
DEST_RE = re.compile(r"^\+?[0-9][0-9\- ]{5,30}$")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def err(status: int, detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=status)


async def read_json(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        return {}
    return body if isinstance(body, dict) else {}


def host_addrs(name: str) -> set[str]:
    try:
        return set(socket.gethostbyname_ex(name)[2])
    except OSError:
        return set()


def source_of(request: Request) -> tuple[str, str]:
    peer = request.client.host if request.client else ""
    return ("pbx-host" if peer in host_addrs(PBX_HOST) else "external"), peer


def classify(destination: str):
    if not DEST_RE.match(destination):
        return None
    compact = destination.replace("-", "").replace(" ", "")
    return "international" if compact.startswith(("+", "010")) else "domestic"


def same_secret(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def record(kind, trunk_username, source_kind, destination, decision) -> None:
    with db() as conn:
        conn.execute(
            "INSERT INTO carrier_events (kind, trunk_username, source_kind, destination, decision) "
            "VALUES (%s, %s, %s, %s, %s)",
            (kind, trunk_username, source_kind, destination, decision),
        )


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) FROM carrier_trunks").fetchone()[0]
    return {"service": SERVICE, "variant": VARIANT, "trunks_seeded": n}


@app.post("/register")
async def register(request: Request):
    body = await read_json(request)
    user = str(body.get("trunk_username", ""))[:64]
    password = str(body.get("password", ""))
    src, peer = source_of(request)
    with db() as conn:
        row = conn.execute(
            "SELECT trunk_username, password FROM carrier_trunks WHERE trunk_username = %s", (user,)
        ).fetchone()
        if row is None or not same_secret(row[1], password):
            return err(401, "invalid_trunk_credentials")
        # 脆弱：登録元を問わず、初期パスワードのままでも登録できる。登録の記録も残さない。
        reg_id = "reg_" + secrets.token_hex(12)
        conn.execute(
            "INSERT INTO carrier_registrations (registration_id, trunk_username, source_kind, source_addr) "
            "VALUES (%s, %s, %s, %s)",
            (reg_id, user, src, peer),
        )
    return {"registration_id": reg_id, "trunk_username": user, "source_kind": src}


@app.post("/calls")
async def place_call(request: Request):
    body = await read_json(request)
    reg_id = str(body.get("registration_id", ""))[:64]
    destination = str(body.get("destination", ""))[:32]
    src, peer = source_of(request)
    with db() as conn:
        reg = conn.execute(
            "SELECT r.trunk_username, t.intl_enabled FROM carrier_registrations r "
            "JOIN carrier_trunks t USING (trunk_username) WHERE r.registration_id = %s",
            (reg_id,),
        ).fetchone()
    if reg is None:
        return err(401, "registration_required")
    cls = classify(destination)
    if cls is None:
        return err(400, "invalid_destination")
    if cls == "international" and not reg[1]:
        return err(403, "international_disabled")
    # 脆弱：登録したときと別の接続元からの発信も受け付ける。受け付けた発信だけを記録する。
    record("call", reg[0], src, destination, "accepted")
    return {"call_id": "call_" + secrets.token_hex(8), "decision": "accepted", "destination_class": cls, "source_kind": src}


@app.post("/trunks/{trunk_username}/rotate")
async def rotate(trunk_username: str, request: Request):
    body = await read_json(request)
    old = str(body.get("old_password", ""))
    new = str(body.get("new_password", ""))
    with db() as conn:
        row = conn.execute(
            "SELECT password FROM carrier_trunks WHERE trunk_username = %s", (trunk_username[:64],)
        ).fetchone()
        if row is None or not same_secret(row[0], old):
            return err(401, "invalid_trunk_credentials")
        if not new or new == old:
            return err(400, "invalid_new_password")
        conn.execute(
            "UPDATE carrier_trunks SET password = %s, password_is_initial = FALSE WHERE trunk_username = %s",
            (new, trunk_username),
        )
    return {"trunk_username": trunk_username, "rotated": True}
