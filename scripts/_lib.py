"""reproduce.sh / verify_fixed.sh から使う共通ヘルパ。すべて架空データ・127.0.0.1 のみ。"""
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

BASE = os.environ.get("BASE_URL", "http://127.0.0.1:25440")
OPS = os.environ.get("OPS_URL", "http://127.0.0.1:25441")


def fail(msg: str):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def ok(msg: str):
    print(f"PASS: {msg}")


def call(method, path, body=None, token=None, base=None):
    url = (base or BASE) + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        return -1, f"ERR: {e}"


def as_json(text):
    try:
        return json.loads(text)
    except Exception:
        return {}


def psql(sql: str) -> str:
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres",
         "-d", "voice_lab", "-t", "-A", "-c", sql],
        capture_output=True, text=True,
    )
    if p.returncode != 0:
        fail(f"psql failed: {p.stderr.strip()}")
    return p.stdout.strip()


def api_exec(code: str) -> str:
    """console コンテナ内で DB 接続ロールの権限を確かめる（最後の行の JSON を返す）。"""
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "console", "python3", "-c", code],
        capture_output=True, text=True,
    )
    return (p.stdout + p.stderr).strip()


def sample_login():
    """漏えいした外部監視アカウントの登録内容（教材用）を読み出す。"""
    import pathlib
    reg = json.loads(pathlib.Path("samples/external_monitor_registration.json").read_text(encoding="utf-8"))
    auth = reg.get("auth") or {}
    return auth.get("username"), auth.get("password"), auth.get("type")
