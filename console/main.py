"""教材用の管理コンソール（main ブランチ：脆弱構成）。

テナントの構内交換機を預かる事業者の管理画面を、最小構成で模したもの。データはすべて架空。
入口（インターネット側 / 運用拠点側）はゲートウェイが X-Lab-Entry ヘッダーで付ける（利用者の送った値は上書きされる）。
"""
import html
import json
import os
import secrets
import urllib.error
import urllib.request

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

SERVICE = "jusnity-voice-console-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
CARRIER_URL = os.environ.get("CARRIER_URL", "http://carrier:8000")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
SESSIONS: dict[str, dict] = {}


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


def entry_of(request: Request) -> str:
    return request.headers.get("x-lab-entry", "unknown")


def presented_token(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    if auth[:7].lower() == "bearer ":
        return auth[7:].strip()
    return request.cookies.get("lab_session", "")


def write_audit(actor, actor_kind, entry, action, target, decision) -> None:
    with db() as conn:
        conn.execute(
            "INSERT INTO console_audit_log (actor, actor_kind, entry, action, target, decision) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (actor, actor_kind, entry, action, target, decision),
        )


def load_trunk(tenant_id: int):
    with db() as conn:
        return conn.execute(
            "SELECT t.tenant_id, t.tenant_name, c.trunk_username, c.trunk_password, c.password_updated_at "
            "FROM tenants t JOIN trunk_configs c USING (tenant_id) WHERE t.tenant_id = %s",
            (tenant_id,),
        ).fetchone()


def require_admin(request: Request):
    # 脆弱：接続元（入口）を問わない。監視用アカウントも管理者ロールなので通る。
    s = SESSIONS.get(presented_token(request))
    if s is None:
        return None, err(401, "authentication_required")
    if s["role"] != "admin":
        return None, err(403, "forbidden_scope")
    return s, None


def carrier_rotate(trunk_username: str, old_password: str, new_password: str):
    req = urllib.request.Request(
        f"{CARRIER_URL}/trunks/{trunk_username}/rotate",
        data=json.dumps({"old_password": old_password, "new_password": new_password}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status == 200, "ok"
    except urllib.error.HTTPError as e:
        return False, f"carrier_rejected_{e.code}"
    except Exception:
        return False, "carrier_unreachable"


@app.get("/console/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) FROM tenants").fetchone()[0]
    return {"service": SERVICE, "variant": VARIANT, "tenants_seeded": n}


@app.post("/console/login")
async def login(request: Request):
    body = await read_json(request)
    username = str(body.get("username", ""))[:64]
    password = str(body.get("password", ""))
    entry = entry_of(request)
    with db() as conn:
        row = conn.execute(
            "SELECT username, account_kind, role FROM console_users "
            "WHERE username = %s AND login_enabled AND password_hash = crypt(%s, password_hash)",
            (username, password),
        ).fetchone()
    if row is None:
        write_audit(username or None, "unverified", entry, "login", "console", "denied_invalid_credentials")
        return err(401, "invalid_credentials")
    # 脆弱：多要素認証を求めない（mfa_totp_secret を確認しない）。入口（接続元）も問わない。
    token = "sess_" + secrets.token_urlsafe(24)
    SESSIONS[token] = {"username": row[0], "account_kind": row[1], "role": row[2]}
    write_audit(row[0], row[1], entry, "login", "console", "allowed")
    resp = JSONResponse({"session_token": token, "username": row[0], "role": row[2]})
    resp.set_cookie("lab_session", token, httponly=True, samesite="strict")
    return resp


@app.get("/console/api/status")
def status(request: Request):
    # 外部の監視サービスが定期的に呼ぶ状態確認。main ではログインしたセッションで呼ぶ。
    if SESSIONS.get(presented_token(request)) is None:
        return err(401, "authentication_required")
    with db() as conn:
        n = conn.execute("SELECT count(*) FROM tenants").fetchone()[0]
    return {"service": SERVICE, "status": "ok", "tenant_count": n}


@app.get("/console/api/tenants")
def list_tenants(request: Request):
    s, e = require_admin(request)
    if e:
        return e
    with db() as conn:
        rows = conn.execute(
            "SELECT t.tenant_id, t.tenant_name, c.trunk_username "
            "FROM tenants t JOIN trunk_configs c USING (tenant_id) ORDER BY t.tenant_id"
        ).fetchall()
    return {"tenants": [{"tenant_id": r[0], "tenant_name": r[1], "trunk_username": r[2]} for r in rows]}


@app.get("/console/api/tenants/{tenant_id}/trunk")
def trunk_detail(tenant_id: int, request: Request):
    s, e = require_admin(request)
    if e:
        return e
    row = load_trunk(tenant_id)
    if row is None:
        return err(404, "not_found")
    # 脆弱：回線のパスワードを平文で返す。参照したことも記録しない。
    return {
        "tenant_id": row[0],
        "tenant_name": row[1],
        "trunk_username": row[2],
        "trunk_password": row[3],
        "password_updated_at": row[4].isoformat(),
    }


@app.get("/console/tenants/{tenant_id}/trunk", response_class=HTMLResponse)
def trunk_page(tenant_id: int, request: Request):
    s, e = require_admin(request)
    if e:
        return e
    row = load_trunk(tenant_id)
    if row is None:
        return err(404, "not_found")
    name, user, pw = (html.escape(str(x), quote=True) for x in (row[1], row[2], row[3]))
    # 脆弱：伏せ字の入力欄にも隠し項目にも、平文のパスワードが入っている
    return HTMLResponse(
        f"""<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>回線設定 - {name}</title></head>
<body><h1>回線設定：{name}</h1>
<form method="post" action="#">
<label>回線ユーザー名 <input type="text" name="trunk_username" value="{user}" readonly></label><br>
<label>回線パスワード <input type="password" name="trunk_password_view" value="{pw}"></label><br>
<input type="hidden" name="trunk_password" value="{pw}">
</form></body></html>"""
    )


@app.put("/console/api/tenants/{tenant_id}/trunk/password")
async def rotate_trunk_password(tenant_id: int, request: Request):
    s, e = require_admin(request)
    if e:
        return e
    body = await read_json(request)
    new_password = str(body.get("new_password", ""))
    if not new_password:
        return err(400, "invalid_input")
    row = load_trunk(tenant_id)
    if row is None:
        return err(404, "not_found")
    ok, detail = carrier_rotate(row[2], row[3], new_password)
    if not ok:
        return err(502, detail)
    with db() as conn:
        conn.execute(
            "UPDATE trunk_configs SET trunk_password = %s, password_updated_at = now() WHERE tenant_id = %s",
            (new_password, tenant_id),
        )
    # 脆弱：変更後の値をそのまま返す
    return {"tenant_id": tenant_id, "trunk_username": row[2], "trunk_password": new_password}
