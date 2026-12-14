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

exec python3 scripts/_reproduce.py
