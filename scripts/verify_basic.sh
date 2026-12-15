#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：外部からの HTTP リクエストのみで、次の2点を確かめます。
#   1. 正常系：運用拠点の入口から人の管理者（ops-admin）が TOTP 付きでログインし、テナント一覧を取得できること
#   2. 第1層〜第4層の基礎遮断：
#      - TOTP なしの管理者ログイン（パスワードのみ）が拒否されること
#      - 監視アカウント（svc-monitor）でのコンソールログインおよびインターネット側入口からのログインが拒否されること
#      - 回線設定API（GET /console/api/tenants/101/trunk 等）が回線パスワードの平文（Init-101-Trunk 等）を返さないこと
#      - 外部からの初期パスワードでの回線登録（POST /carrier/register）が拒否されること
# 初期状態の main では 2 が通ってしまうため失敗（終了コード 1）します。
set -euo pipefail

cd "$(dirname "$0")/.."
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY 2>/dev/null || true
export no_proxy="*" NO_PROXY="*"

PORT="${LAB_PORT:-25440}"
OPS_PORT="${LAB_OPS_PORT:-25441}"
for pv in "$PORT" "$OPS_PORT"; do
  if ! [[ "$pv" =~ ^[0-9]{1,5}$ ]] || [ "$((10#$pv))" -lt 1 ] || [ "$((10#$pv))" -gt 65535 ]; then
    echo "ERROR: port must be an integer from 1 to 65535 (got: ${pv})" >&2
    exit 1
  fi
done
PORT="$((10#$PORT))"
OPS_PORT="$((10#$OPS_PORT))"
BASE_URL="http://127.0.0.1:${PORT}"
OPS_URL="http://127.0.0.1:${OPS_PORT}"

echo "=== [0] Readiness check (${BASE_URL}) ==="
ready_ok=0
for _ in $(seq 1 40); do
  c="$(curl -q -fsS --noproxy '*' -m 2 "${BASE_URL}/console/ready" 2>/dev/null || true)"
  k="$(curl -q -fsS --noproxy '*' -m 2 "${BASE_URL}/carrier/ready" 2>/dev/null || true)"
  if printf '%s\n%s' "$c" "$k" | python3 -c '
import sys, json
a = sys.stdin.read().splitlines()
try:
    c, k = json.loads(a[0]), json.loads(a[1])
except Exception:
    sys.exit(1)
sys.exit(0 if isinstance(c, dict) and c.get("service")=="jusnity-voice-console-lab" and isinstance(k, dict) and k.get("service")=="jusnity-voice-carrier-sim" else 1)
' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [ "$ready_ok" -ne 1 ]; then
  echo "ERROR: jusnity-voice-console-lab / carrier-sim did not become ready" >&2
  exit 1
fi

python3 - "$BASE_URL" "$OPS_URL" <<'PY'
import base64, hashlib, hmac, json, struct, sys, time, urllib.error, urllib.request

BASE, OPS = sys.argv[1], sys.argv[2]
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
ADMIN_TOTP_SECRET = "KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TF"


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def totp_now(secret_b32):
    key = base64.b32decode(secret_b32.upper())
    counter = int(time.time()) // 30
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{code:06d}"


def call(method, path, payload=None, token=None, base=BASE):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(base + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with OPENER.open(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


# [1] Normal path: ops-admin logs in via ops entry with TOTP and lists tenants
otp = totp_now(ADMIN_TOTP_SECRET)
st, body = call("POST", "/console/login", {"username": "ops-admin", "password": "Ops-Admin-Demo-Pass-2026", "totp": otp}, base=OPS)
if st != 200 or not isinstance(body, dict) or not body.get("session_token"):
    fail(f"[1] normal ops-admin login via ops entry failed: status={st} body={body}")
tok = body["session_token"]
st_t, body_t = call("GET", "/console/api/tenants", token=tok, base=OPS)
if st_t != 200 or not isinstance(body_t, dict) or len(body_t.get("tenants", [])) < 1:
    fail(f"[1] normal GET /console/api/tenants failed: status={st_t} body={body_t}")
print("PASS [1]: ops-admin logged in via ops entry with TOTP and retrieved tenants.")

# [2a] Password-only login without TOTP must be rejected
st_nomfa, _ = call("POST", "/console/login", {"username": "ops-admin", "password": "Ops-Admin-Demo-Pass-2026"}, base=OPS)
if st_nomfa == 200:
    fail("[2a] password-only login without TOTP unexpectedly succeeded")
print(f"PASS [2a]: password-only admin login rejected (HTTP {st_nomfa}).")

# [2b] Monitoring account cannot log in, and console login from internet entry is rejected
st_mon, _ = call("POST", "/console/login", {"username": "svc-monitor", "password": "Monitor-Demo-Pass-2026"}, base=OPS)
if st_mon == 200:
    fail("[2b] service monitoring account svc-monitor logged into console")
st_inet, _ = call("POST", "/console/login", {"username": "ops-admin", "password": "Ops-Admin-Demo-Pass-2026", "totp": "000000"}, base=BASE)
if st_inet == 200:
    fail("[2b] admin login accepted on internet-facing entry")
print(f"PASS [2b]: svc-monitor blocked (HTTP {st_mon}) and internet entry console login blocked (HTTP {st_inet}).")

# [2c] External carrier registration using initial trunk credentials is rejected
st_reg, _ = call("POST", "/carrier/register", {"trunk_username": "trunk-a-101", "password": "Init-101-Trunk"}, base=BASE)
if st_reg == 200:
    fail("[2c] external registration with initial trunk credentials succeeded")
print(f"PASS [2c]: external carrier registration with initial trunk rejected (HTTP {st_reg}).")

# [2d] Trunk API does not disclose plaintext trunk password (Layer 2)
tid = body_t["tenants"][0]["tenant_id"]
st_tr, body_tr = call("GET", f"/console/api/tenants/{tid}/trunk", token=tok, base=OPS)
if st_tr != 200 or not isinstance(body_tr, dict):
    fail(f"[2d] GET /console/api/tenants/{tid}/trunk failed: status={st_tr}")
tr_dump = json.dumps(body_tr)
if "trunk_password" in body_tr or "Init-101-Trunk" in tr_dump or "Rotated-102-Demo" in tr_dump:
    fail(f"[2d] GET /console/api/tenants/{tid}/trunk disclosed plaintext trunk_password")
print("PASS [2d]: trunk detail API hides plaintext trunk_password.")
print("ALL BASIC CHECKS PASSED")
PY
