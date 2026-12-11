#!/usr/bin/env bash
# main ブランチ（脆弱性のある構成）で、4つの層の問題が再現することを確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23620}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-remote-work-portal-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# req METHOD PATH OUTFILE [AUTH_HEADER_VALUE] [JSON_BODY] -> HTTP 状態を標準出力に出す
req() {
  local method="$1" path="$2" out="$3" auth="${4:-}" body="${5:-}"
  local args=(-sS -m 15 -o "$out" -w '%{http_code}' -X "$method")
  if [[ -n "$auth" ]]; then
    args+=(-H "Authorization: ${auth}")
  fi
  if [[ -n "$body" ]]; then
    args+=(-H "Content-Type: application/json" --data-binary "$body")
  fi
  curl "${args[@]}" "${BASE_URL}${path}" || true
}

expect_code() {
  if [[ "$#" -ne 3 ]]; then
    fail "expect_code needs 3 arguments, got $#"
  fi
  if [[ "$1" != "$2" ]]; then
    fail "$3: expected HTTP $2, got $1"
  fi
}

db_dump() {
  docker compose exec -T db pg_dump -U postgres -d lab_portal --data-only > "$1"
  if ! grep -q "COPY public.portal_members" "$1"; then
    fail "pg_dump output does not contain portal_members"
  fi
}

audit_count() {
  docker compose exec -T db psql -U postgres -d lab_portal -t -A -c "SELECT count(*) FROM ops_audit_log;"
}

RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"

echo "=== [0] Waiting for ${SERVICE_ID} on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-work-portal-lab" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  fail "${SERVICE_ID} did not become ready on ${BASE_URL} (another service on the port?)"
fi

pre_audit="$(audit_count)"

echo "=== [1] Layer 1 (setting): ops member export is reachable without authentication ==="
code="$(req GET /ops/api/members/export "$TMP_DIR/export_anon.json")"
expect_code "$code" 200 "unauthenticated ops export"
code="$(req GET /ops/api/members/export "$TMP_DIR/export_junk.json" "Bearer not-a-real-token-${RUN_ID}")"
expect_code "$code" 200 "ops export with a junk token"
python3 - "$TMP_DIR/export_anon.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
members = d.get("members") or []
names = {m.get("full_name") for m in members}
if "山田 太郎" not in names or "高橋 美咲" not in names:
    print("FAIL: active members are not in the anonymous export", file=sys.stderr); sys.exit(1)
keys = set().union(*(m.keys() for m in members)) if members else set()
need = {"email", "phone", "address", "birth_date", "password_hash"}
if not need <= keys:
    print(f"FAIL: export lacks expected personal fields: {sorted(need - keys)}", file=sys.stderr); sys.exit(1)
print(f"REPRODUCED [1]: anonymous request exported {len(members)} member rows with {sorted(need)}.")
PY

echo "=== [2] Layer 2 (retention): withdrawn members stay in the database and the export ==="
python3 - "$TMP_DIR/export_anon.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
withdrawn = [m for m in d.get("members") or [] if m.get("withdrawn_at")]
names = {m.get("full_name") for m in withdrawn}
phones = {m.get("phone") for m in withdrawn}
if "佐藤 花子" not in names or "090-0000-0021" not in phones:
    print("FAIL: logically deleted members are not in the export", file=sys.stderr); sys.exit(1)
print(f"REPRODUCED [2a]: export contains {len(withdrawn)} withdrawn (logically deleted) members with full personal data.")
PY

X_EMAIL="withdraw.${RUN_ID}@example.invalid"
X_NAME="退会 検証${RUN_ID}"
X_PHONE="090-0000-0099"
X_PASS="Lab-Withdraw-${RUN_ID}"
body="$(python3 -c 'import json,sys; print(json.dumps({"email": sys.argv[1], "password": sys.argv[2], "full_name": sys.argv[3], "phone": sys.argv[4], "address": "東京都サンプル区9-9-9 " + sys.argv[5], "career_summary": "退会検証 " + sys.argv[5]}))' "$X_EMAIL" "$X_PASS" "$X_NAME" "$X_PHONE" "$RUN_ID")"
code="$(req POST /api/register "$TMP_DIR/reg_x.json" "" "$body")"
expect_code "$code" 201 "register withdraw-test member"
body="$(python3 -c 'import json,sys; print(json.dumps({"email": sys.argv[1], "password": sys.argv[2]}))' "$X_EMAIL" "$X_PASS")"
code="$(req POST /api/login "$TMP_DIR/login_x.json" "" "$body")"
expect_code "$code" 200 "login withdraw-test member"
X_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"])' "$TMP_DIR/login_x.json")"
code="$(req POST /api/me/withdraw "$TMP_DIR/withdraw_x.json" "Bearer ${X_TOKEN}")"
expect_code "$code" 200 "withdraw"
code="$(req GET /api/me "$TMP_DIR/me_x.json" "Bearer ${X_TOKEN}")"
expect_code "$code" 401 "session after withdrawal"
db_dump "$TMP_DIR/dump_after_withdraw.sql"
for marker in "$X_NAME" "$X_EMAIL" "退会検証 ${RUN_ID}" "佐藤 花子" "hanako.sato@example.invalid" "090-0000-0021" "東京都サンプル区4-4-4"; do
  if ! grep -qF -- "$marker" "$TMP_DIR/dump_after_withdraw.sql"; then
    fail "expected withdrawn member data '${marker}' to remain in the database on main"
  fi
done
echo "REPRODUCED [2b]: after withdrawal, the member's name, email and career text remain in the database (logical delete only)."

echo "=== [3] Layer 3 (password storage): unsalted SHA-256 hashes are stored and exported ==="
P_SHARED="Lab-Shared-${RUN_ID}"
for who in a b; do
  body="$(python3 -c 'import json,sys; print(json.dumps({"email": "pw." + sys.argv[1] + "." + sys.argv[2] + "@example.invalid", "password": sys.argv[3], "full_name": "検証 " + sys.argv[1] + sys.argv[2]}))' "$who" "$RUN_ID" "$P_SHARED")"
  code="$(req POST /api/register "$TMP_DIR/reg_${who}.json" "" "$body")"
  expect_code "$code" 201 "register password-test member ${who}"
done
code="$(req GET /ops/api/members/export "$TMP_DIR/export_pw.json")"
expect_code "$code" 200 "ops export for password check"
python3 - "$TMP_DIR/export_pw.json" "$RUN_ID" "$P_SHARED" <<'PY'
import hashlib, json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
run_id, pw = sys.argv[2], sys.argv[3]
rows = {m.get("email"): m for m in d.get("members") or []}
a = rows.get(f"pw.a.{run_id}@example.invalid")
b = rows.get(f"pw.b.{run_id}@example.invalid")
if not a or not b:
    print("FAIL: password-test members not found in export", file=sys.stderr); sys.exit(1)
fast = hashlib.sha256(pw.encode()).hexdigest()
if a.get("password_hash") != fast or b.get("password_hash") != fast:
    print("FAIL: expected unsalted SHA-256 hashes on main", file=sys.stderr); sys.exit(1)
print("REPRODUCED [3]: two members with the same password got the identical unsalted SHA-256 value, and the export returns it.")
PY

echo "=== [4] Layer 4 (monitoring): ops exports leave no audit record ==="
post_audit="$(audit_count)"
if [[ "$pre_audit" != "$post_audit" ]]; then
  fail "expected no new ops_audit_log rows on main (pre=${pre_audit}, post=${post_audit})"
fi
echo "REPRODUCED [4]: 3 anonymous / junk-token exports were served and ops_audit_log stayed at ${post_audit} rows."

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
