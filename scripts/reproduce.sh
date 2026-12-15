#!/usr/bin/env bash
# main（脆弱構成）で、監視用アカウントの範囲・回線情報の再表示・初期値/発信制限・入口/監査の4層の穴が
# そろって成り立つことを確かめる教材用スクリプト。架空データ・127.0.0.1 のみ。解答は含まない。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25440}"
OPS_PORT="${LAB_OPS_PORT:-25441}"
export BASE_URL="http://127.0.0.1:${PORT}"
export OPS_URL="http://127.0.0.1:${OPS_PORT}"

echo "=== [0] Waiting for service readiness ==="
ready_ok=0
for _ in $(seq 1 40); do
  c="$(curl -fsS -m 2 "${BASE_URL}/console/ready" 2>/dev/null || true)"
  k="$(curl -fsS -m 2 "${BASE_URL}/carrier/ready" 2>/dev/null || true)"
  if printf '%s\n%s' "$c" "$k" | python3 -c '
import sys, json
a = sys.stdin.read().splitlines()
try:
    c, k = json.loads(a[0]), json.loads(a[1])
except Exception:
    sys.exit(1)
sys.exit(0 if c.get("service")=="jusnity-voice-console-lab" and c.get("tenants_seeded")==3
         and k.get("service")=="jusnity-voice-carrier-sim" and k.get("trunks_seeded")==3 else 1)' 2>/dev/null; then
    ready_ok=1; break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab services did not become ready on ${BASE_URL}" >&2
  exit 1
fi

PYTHONPATH="$(pwd)/scripts:${PYTHONPATH:-}" exec python3 - <<'PY'
"""main（脆弱構成）で4層の穴がそろうことを確かめる教材用チェック。偽陽性を避けるため各層を明示分岐で判定する。"""
import secrets

from _lib import BASE, OPS, call, as_json, psql, api_exec, fail, ok, sample_login

start_event = int(psql("SELECT coalesce(max(event_id), 0) FROM carrier_events"))
start_audit = int(psql("SELECT coalesce(max(audit_id), 0) FROM console_audit_log"))

# ---- 層1：外部に預けた監視用アカウントが、管理者ロールのまま管理画面にログインできる ----
user, password, kind = sample_login()
if kind != "login" or user != "svc-monitor" or not password:
    fail(f"sample registration should hold a leaked console login (got type={kind}, user={user})")
st, body = call("POST", "/console/login", {"username": user, "password": password})
tok = as_json(body).get("session_token")
if st != 200 or not tok:
    fail(f"leaked monitor account could not log in (status={st})")
if as_json(body).get("role") != "admin":
    fail(f"monitor account is expected to have admin role on vulnerable main (got {as_json(body).get('role')})")
ok("[1] leaked monitoring account logged into the console with admin scope")

# ---- 層2：管理画面と設定APIが回線パスワードを平文で返す（伏せ字の再表示なし） ----
st, body = call("GET", "/console/api/tenants/101/trunk", token=tok)
j = as_json(body)
if st != 200 or j.get("trunk_password") != "Init-101-Trunk":
    fail(f"trunk secret was not returned in cleartext via API (status={st}, body={body[:200]})")
st, page = call("GET", "/console/tenants/101/trunk", token=tok)
if st != 200 or "Init-101-Trunk" not in page:
    fail("trunk secret was not present in the admin page markup")
ok("[2] trunk secret is readable in cleartext from both the API and the admin page")

# ---- 層3：初期パスワードのトランクが、外部の入口から登録でき、国際発信まで通る ----
st, body = call("POST", "/carrier/register", {"trunk_username": j["trunk_username"], "password": j["trunk_password"]})
reg = as_json(body)
if st != 200 or reg.get("source_kind") != "external":
    fail(f"registration from the internet entry was expected to succeed (status={st}, body={body[:200]})")
st, body = call("POST", "/carrier/calls", {"registration_id": reg["registration_id"], "destination": "+999-0000-0001"})
cj = as_json(body)
if st != 200 or cj.get("decision") != "accepted" or cj.get("destination_class") != "international":
    fail(f"international call from an external source was expected to be accepted (status={st}, body={body[:200]})")
# 回線パスワードの変更も、外部の入口から認証情報だけで通る（確かめたあと元の値に戻す）
st, body = call("GET", "/console/api/tenants/102/trunk", token=tok)
t102 = as_json(body)
cur = t102.get("trunk_password")
if st != 200 or not cur:
    fail(f"could not read trunk 102 secret for the rotation check (status={st})")
tmp = "Repro-102-" + secrets.token_hex(6)
path = f"/carrier/trunks/{t102['trunk_username']}/rotate"
st, body = call("POST", path, {"old_password": cur, "new_password": tmp})
if st != 200:
    fail(f"external trunk password rotation was expected to succeed (status={st}, body={body[:200]})")
st, body = call("POST", path, {"old_password": tmp, "new_password": cur})
if st != 200:
    fail(f"could not restore trunk 102 password after the rotation check (status={st}, body={body[:200]})")
ok("[3] initial-password trunk accepted an external registration and an international call; external rotation also works")

# ---- 層4：入口・最小権限・監査の不足 ----
# 4a: 人の管理者も、インターネット側の入口から多要素認証なし（パスワードだけ）でログインできる。運用拠点側の入口も同じ
for label, base in (("internet", BASE), ("ops", OPS)):
    st, body = call("POST", "/console/login", {"username": "ops-admin", "password": "Ops-Admin-Demo-Pass-2026"}, base=base)
    if st != 200 or as_json(body).get("role") != "admin" or not as_json(body).get("session_token"):
        fail(f"human admin was expected to log in without a second factor via the {label} entry (status={st}, body={body[:200]})")
# 4b: 回線情報の参照（層2で実行済み）も、管理APIの拒否も記録されない。記録されるのはログインだけ
st, _ = call("GET", "/console/api/tenants/101/trunk", token="repro-invalid-token")
if st != 401:
    fail(f"admin API was expected to reject an invalid token (status={st})")
new_audit = int(psql(f"SELECT count(*) FROM console_audit_log WHERE audit_id > {start_audit} AND action <> 'login'"))
if new_audit != 0:
    fail(f"vulnerable main unexpectedly logged trunk-secret reads or admin API denials ({new_audit})")
# 4c: 登録と発信の拒否を実際に起こし、carrier_events に残らないことを確かめる（受け付けた発信だけが残る）
st, _ = call("POST", "/carrier/register", {"trunk_username": "trunk-b-102", "password": "repro-wrong-password"})
if st != 401:
    fail(f"registration with a wrong password was expected to be rejected (status={st})")
st, _ = call("POST", "/carrier/calls", {"registration_id": "reg_repro_unknown", "destination": "03-0000-0001"})
if st != 401:
    fail(f"call without a valid registration was expected to be rejected (status={st})")
rows = psql(f"SELECT coalesce(string_agg(distinct decision, ','), '') FROM carrier_events WHERE event_id > {start_event}")
if rows != "accepted":
    fail(f"vulnerable main is expected to record only accepted calls, got decisions=[{rows}]")
# 4d: DB 接続ロールが監査表を削除できてしまう（過剰権限）
probe = api_exec(
    "import os,json,psycopg\n"
    "r={}\n"
    "with psycopg.connect(os.environ['DATABASE_URL'],autocommit=True) as c:\n"
    "    try:\n"
    "        c.execute('BEGIN'); c.execute('DELETE FROM console_audit_log'); c.execute('ROLLBACK'); r['del']='ok'\n"
    "    except psycopg.Error as e:\n"
    "        r['del']=e.sqlstate\n"
    "print(json.dumps(r))"
)
if as_json(probe.splitlines()[-1] if probe else "{}").get("del") != "ok":
    fail(f"console role was expected to delete audit rows on vulnerable main (probe={probe[:200]})")
ok("[4] human admin logs in from any entry without MFA, secret reads and denied requests are unlogged, and the DB role can wipe the audit log")

print("ALL VULNERABILITY REPRODUCTION CHECKS PASSED")

PY
