"""main（脆弱構成）で4層の穴がそろうことを確かめる教材用チェック。偽陽性を避けるため各層を明示分岐で判定する。"""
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
ok("[3] initial-password trunk accepted an external registration and an international call")

# ---- 層4：入口・最小権限・監査の不足 ----
# 4a: インターネット側の入口だけでなく、運用拠点側の入口もないと判定できないため、入口が接続元で分かれることを確かめる
st_ops, body_ops = call("POST", "/console/login", {"username": user, "password": password}, base=OPS)
if st_ops != 200:
    fail("ops entry login failed")
# 4b: 回線パスワードの参照は記録されない（monitor のログインは記録されるが、参照は残らない）
new_audit = int(psql(f"SELECT count(*) FROM console_audit_log WHERE audit_id > {start_audit} AND action = 'read_trunk_secret'"))
if new_audit != 0:
    fail(f"vulnerable main unexpectedly logged trunk-secret reads ({new_audit})")
# 4c: 拒否された発信・登録は carrier_events に残らない（受け付けた発信だけが残る）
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
ok("[4] entries are not source-restricted, secret reads/denied events are unlogged, and the DB role can wipe the audit log")

print("ALL VULNERABILITY REPRODUCTION CHECKS PASSED")
