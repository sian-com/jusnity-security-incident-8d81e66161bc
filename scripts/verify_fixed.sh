#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層の修正と正常系をそれぞれ独立に確かめる。
# どれか1層の修正を戻すと、その層の検査で終了コード 1 になる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23620}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-remote-work-portal-lab"
OPS_TOKEN="${LAB_OPS_TOKEN:-demo_ops_token_change_me}"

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

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_portal -v ON_ERROR_STOP=1 -t -A -c "$1"
}

db_dump() {
  docker compose exec -T db pg_dump -U postgres -d lab_portal --data-only > "$1"
  if ! grep -q "COPY public.portal_members" "$1"; then
    fail "pg_dump output does not contain portal_members"
  fi
}

login_body() {
  python3 -c 'import json,sys; print(json.dumps({"email": sys.argv[1], "password": sys.argv[2]}))' "$1" "$2"
}

json_field() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}

RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-work-portal-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  fail "${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on the port?)"
fi
ACTIVE_COUNT="$(psql_q "SELECT count(*) FROM portal_members WHERE withdrawn_at IS NULL AND status = 'active';")"

# 正常系：求人一覧と現役会員のログイン
code="$(req GET /api/jobs "$TMP_DIR/jobs.json")"
expect_code "$code" 200 "public job list"
code="$(req POST /api/login "$TMP_DIR/login_yamada.json" "" "$(login_body taro.yamada@example.invalid LabDemoPass-01)")"
expect_code "$code" 200 "active member login (taro.yamada)"
MEMBER_TOKEN="$(json_field "$TMP_DIR/login_yamada.json" token)"
code="$(req GET /api/me "$TMP_DIR/me_yamada.json" "Bearer ${MEMBER_TOKEN}")"
expect_code "$code" 200 "active member /api/me"

echo "=== [1] Layer 1 (setting): ops export requires the ops token (fail-closed) ==="
i=0
for auth in "" "Basic ZGVtbzpkZW1v" "Bearer" "Bearer not-a-real-token-${RUN_ID}" "Bearer ${OPS_TOKEN}x" "Bearer x${OPS_TOKEN}" "Bearer ${MEMBER_TOKEN}"; do
  i=$((i + 1))
  code="$(req GET /ops/api/members/export "$TMP_DIR/deny_${i}.json" "$auth")"
  case "$code" in
    401|403) ;;
    *) fail "ops export case ${i} expected 401/403, got ${code}" ;;
  esac
  if grep -qF "090-0000-0011" "$TMP_DIR/deny_${i}.json"; then
    fail "ops export case ${i} leaked member data in the error body"
  fi
done
code="$(req GET "/ops/api/members/export?token=${OPS_TOKEN}" "$TMP_DIR/deny_query.json")"
expect_code "$code" 401 "ops token in the query string must not be accepted"
code="$(req GET /ops/api/members/export "$TMP_DIR/deny_member.json" "Bearer ${MEMBER_TOKEN}")"
expect_code "$code" 403 "member session token on ops export"
code="$(req GET /ops/api/members/export/ "$TMP_DIR/deny_slash.json")"
if [[ "$code" == "200" ]] || grep -qF "090-0000-0011" "$TMP_DIR/deny_slash.json"; then
  fail "trailing-slash variant of ops export must not return data (got ${code})"
fi
code="$(req GET /ops/api/members/export "$TMP_DIR/export_ok.json" "Bearer ${OPS_TOKEN}")"
expect_code "$code" 200 "ops export with the ops token"
python3 - "$TMP_DIR/export_ok.json" "$ACTIVE_COUNT" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
members = d.get("members")
if not isinstance(members, list) or len(members) != int(sys.argv[2]) or d.get("count") != len(members):
    print(f"FAIL: ops export should list exactly {sys.argv[2]} active members", file=sys.stderr); sys.exit(1)
names = {m.get("full_name") for m in members}
for need in ("山田 太郎", "鈴木 一郎", "高橋 美咲"):
    if need not in names:
        print(f"FAIL: active member {need} missing from ops export", file=sys.stderr); sys.exit(1)
print(f"PASS [1]: missing/malformed/foreign credentials (10 requests) were rejected and the ops token exported {len(members)} active members.")
PY

echo "=== [2] Layer 2 (retention): withdrawn members are physically deleted ==="
db_dump "$TMP_DIR/dump_seed.sql"
for marker in "佐藤 花子" "サトウ ハナコ" "hanako.sato@example.invalid" "090-0000-0041" "東京都サンプル区4-4-4" \
              "090-0000-0021" "東京都サンプル区2-2-2" "経理事務 10年（旧登録）" "面談の候補日" "旧アカウントからの問い合わせ"; do
  if grep -qF -- "$marker" "$TMP_DIR/dump_seed.sql"; then
    fail "logically deleted seed data '${marker}' is still in the database"
  fi
done
for marker in "山田 太郎" "090-0000-0011" "高橋 美咲" "090-0000-0031" "経理事務 11年" "稼働開始日を確認したい"; do
  if ! grep -qF -- "$marker" "$TMP_DIR/dump_seed.sql"; then
    fail "active member data '${marker}' must remain in the database"
  fi
done
if ! grep -qF "COPY public.portal_jobs" "$TMP_DIR/dump_seed.sql" || ! grep -qF "データ入力（在宅・短時間）" "$TMP_DIR/dump_seed.sql"; then
  fail "job data must remain"
fi
code="$(req POST /api/login "$TMP_DIR/login_suzuki.json" "" "$(login_body ichiro.suzuki@example.invalid LabDemoPass-03)")"
expect_code "$code" 200 "re-registered member with the same email as a purged record can log in"
code="$(req POST /api/login "$TMP_DIR/login_suzuki_old.json" "" "$(login_body ichiro.suzuki@example.invalid LabDemoPass-02)")"
expect_code "$code" 401 "old (withdrawn) credentials must not log in"

X_EMAIL="withdraw.${RUN_ID}@example.invalid"
X_NAME="退会 検証${RUN_ID}"
X_PASS="Lab-Withdraw-${RUN_ID}"
body="$(python3 -c 'import json,sys; print(json.dumps({"email": sys.argv[1], "password": sys.argv[2], "full_name": sys.argv[3], "phone": "090-0000-0099", "address": "東京都サンプル区9-9-9 " + sys.argv[4], "career_summary": "退会検証 " + sys.argv[4]}))' "$X_EMAIL" "$X_PASS" "$X_NAME" "$RUN_ID")"
code="$(req POST /api/register "$TMP_DIR/reg_x.json" "" "$body")"
expect_code "$code" 201 "register withdraw-test member"
X_ID="$(json_field "$TMP_DIR/reg_x.json" member_id)"
psql_q "INSERT INTO portal_messages (member_id, body) VALUES (${X_ID}, 'msg-${RUN_ID}');" > /dev/null
psql_q "INSERT INTO portal_applications (member_id, job_id, status) VALUES (${X_ID}, 1, 'app-${RUN_ID}');" > /dev/null
code="$(req POST /api/login "$TMP_DIR/login_x.json" "" "$(login_body "$X_EMAIL" "$X_PASS")")"
expect_code "$code" 200 "login withdraw-test member"
X_TOKEN="$(json_field "$TMP_DIR/login_x.json" token)"
code="$(req POST /api/me/withdraw "$TMP_DIR/withdraw_x.json" "Bearer ${X_TOKEN}")"
expect_code "$code" 200 "withdraw"
code="$(req GET /api/me "$TMP_DIR/me_x.json" "Bearer ${X_TOKEN}")"
expect_code "$code" 401 "session after withdrawal"
code="$(req POST /api/login "$TMP_DIR/login_x2.json" "" "$(login_body "$X_EMAIL" "$X_PASS")")"
expect_code "$code" 401 "login after withdrawal"
db_dump "$TMP_DIR/dump_withdraw.sql"
for marker in "$X_NAME" "$X_EMAIL" "退会検証 ${RUN_ID}" "msg-${RUN_ID}" "app-${RUN_ID}"; do
  if grep -qF -- "$marker" "$TMP_DIR/dump_withdraw.sql"; then
    fail "withdrawn member data '${marker}' was not physically deleted"
  fi
done
sessions_left="$(psql_q "SELECT count(*) FROM portal_sessions WHERE member_id = ${X_ID};")"
if [[ "$sessions_left" != "0" ]]; then
  fail "sessions of the withdrawn member remain (${sessions_left})"
fi

# 運用中に論理削除の行が紛れ込んでも、定期処理で消えること（現役の行は消えないこと）
psql_q "INSERT INTO portal_members (email, password_hash, full_name, status, withdrawn_at) VALUES ('legacy.${RUN_ID}@example.invalid', 'x', '旧退会 ${RUN_ID}', 'withdrawn', now());" > /dev/null
psql_q "INSERT INTO portal_members (email, password_hash, full_name, status, withdrawn_at) VALUES ('legacy2.${RUN_ID}@example.invalid', 'x', '旧退会2 ${RUN_ID}', 'withdrawn', NULL);" > /dev/null
psql_q "INSERT INTO portal_members (email, password_hash, full_name) VALUES ('control.${RUN_ID}@example.invalid', 'x', '対照 ${RUN_ID}');" > /dev/null
purged=0
for _ in $(seq 1 20); do
  left="$(psql_q "SELECT count(*) FROM portal_members WHERE email IN ('legacy.${RUN_ID}@example.invalid', 'legacy2.${RUN_ID}@example.invalid');")"
  if [[ "$left" == "0" ]]; then
    purged=1
    break
  fi
  sleep 1
done
if [[ "$purged" -ne 1 ]]; then
  fail "logically deleted rows inserted at runtime were not purged within 20s"
fi
control_left="$(psql_q "SELECT count(*) FROM portal_members WHERE email = 'control.${RUN_ID}@example.invalid';")"
if [[ "$control_left" != "1" ]]; then
  fail "the periodic purge must not delete active members (control rows=${control_left})"
fi
psql_q "DELETE FROM portal_members WHERE email = 'control.${RUN_ID}@example.invalid';" > /dev/null
echo "PASS [2]: seed withdrawn data is gone, withdrawal deletes member/session/message/application rows, runtime logical deletes are purged, active data remains."

echo "=== [3] Layer 3 (password storage): salted scrypt, legacy values rewrapped, no hashes exported ==="
legacy_left="$(psql_q "SELECT count(*) FROM portal_members WHERE password_hash !~ '^scrypt(-sha256)?[\$]';")"
if [[ "$legacy_left" != "0" ]]; then
  fail "${legacy_left} member rows still hold a non-scrypt password value"
fi
P_SHARED="Lab-Shared-${RUN_ID}"
for who in a b; do
  body="$(python3 -c 'import json,sys; print(json.dumps({"email": "pw." + sys.argv[1] + "." + sys.argv[2] + "@example.invalid", "password": sys.argv[3], "full_name": "検証 " + sys.argv[1] + sys.argv[2]}))' "$who" "$RUN_ID" "$P_SHARED")"
  code="$(req POST /api/register "$TMP_DIR/reg_${who}.json" "" "$body")"
  expect_code "$code" 201 "register password-test member ${who}"
  code="$(req POST /api/login "$TMP_DIR/login_${who}.json" "" "$(login_body "pw.${who}.${RUN_ID}@example.invalid" "$P_SHARED")")"
  expect_code "$code" 200 "login password-test member ${who} with the right password"
done
code="$(req POST /api/login "$TMP_DIR/login_bad.json" "" "$(login_body "pw.a.${RUN_ID}@example.invalid" "${P_SHARED}-wrong")")"
expect_code "$code" 401 "login with a wrong password"
psql_q "SELECT password_hash FROM portal_members WHERE email IN ('pw.a.${RUN_ID}@example.invalid', 'pw.b.${RUN_ID}@example.invalid') ORDER BY email;" > "$TMP_DIR/pw_rows.txt"
before_takahashi="$(psql_q "SELECT split_part(password_hash, '\$', 1) FROM portal_members WHERE email = 'misaki.takahashi@example.invalid';")"
code="$(req POST /api/login "$TMP_DIR/login_takahashi.json" "" "$(login_body misaki.takahashi@example.invalid LabDemoPass-05)")"
expect_code "$code" 200 "seed member login after legacy hash migration"
after_takahashi="$(psql_q "SELECT split_part(password_hash, '\$', 1) FROM portal_members WHERE email = 'misaki.takahashi@example.invalid';")"
db_dump "$TMP_DIR/dump_pw.sql"
python3 - "$TMP_DIR/pw_rows.txt" "$TMP_DIR/dump_pw.sql" "$P_SHARED" "$before_takahashi" "$after_takahashi" "$TMP_DIR/export_ok.json" <<'PY'
import base64, hashlib, json, pathlib, re, sys
rows = [x for x in pathlib.Path(sys.argv[1]).read_text().splitlines() if x.strip()]
dump = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
pw, before, after = sys.argv[3], sys.argv[4], sys.argv[5]
if len(rows) != 2 or not all(r.startswith("scrypt$") for r in rows):
    print(f"FAIL: new members must be stored as scrypt$...: {[r[:12] for r in rows]}", file=sys.stderr); sys.exit(1)
if rows[0] == rows[1] or rows[0].split("$")[4] == rows[1].split("$")[4]:
    print("FAIL: the same password produced the same stored value or salt", file=sys.stderr); sys.exit(1)
if pw in dump:
    print("FAIL: plaintext password found in the database", file=sys.stderr); sys.exit(1)
for algo in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512"):
    raw = hashlib.new(algo, pw.encode()).digest()
    for form in (raw.hex(), raw.hex().upper(), base64.b64encode(raw).decode()):
        if form in dump:
            print(f"FAIL: unsalted {algo} of the password found in the database", file=sys.stderr); sys.exit(1)
for i in range(1, 6):
    legacy = hashlib.sha256(f"LabDemoPass-0{i}".encode()).hexdigest()
    if legacy in dump:
        print(f"FAIL: legacy unsalted SHA-256 of seed password #{i} still stored", file=sys.stderr); sys.exit(1)
if before not in ("scrypt", "scrypt-sha256") or after != "scrypt":
    print(f"FAIL: seed hash should be rewrapped then upgraded on login (before={before}, after={after})", file=sys.stderr); sys.exit(1)
d = json.loads(pathlib.Path(sys.argv[6]).read_text(encoding="utf-8"))
keys = set().union(*(m.keys() for m in d["members"]))
bad = [k for k in keys if re.search(r"pass|hash|salt|secret", k, re.I)]
if bad:
    print(f"FAIL: ops export contains credential fields {bad}", file=sys.stderr); sys.exit(1)
print(f"PASS [3]: salted scrypt (distinct values for the same password), no fast hashes stored, seed hash {before} -> {after} on login, export has no credential fields.")
PY

echo "=== [4] Layer 4 (monitoring): allowed and denied exports are audited without personal data ==="
pre_max="$(psql_q "SELECT coalesce(max(log_id), 0) FROM ops_audit_log;")"
code="$(req GET /ops/api/members/export "$TMP_DIR/a1.json")"
expect_code "$code" 401 "audit probe: anonymous"
code="$(req GET /ops/api/members/export "$TMP_DIR/a2.json" "Bearer junk-${RUN_ID}")"
expect_code "$code" 401 "audit probe: junk token"
code="$(req GET /ops/api/members/export "$TMP_DIR/a3.json" "Bearer ${MEMBER_TOKEN}")"
expect_code "$code" 403 "audit probe: member token"
code="$(req GET /ops/api/members/export "$TMP_DIR/a4.json" "Bearer ${OPS_TOKEN}")"
expect_code "$code" 200 "audit probe: ops token"
EXPORTED="$(json_field "$TMP_DIR/a4.json" count)"
YAMADA_ID="$(psql_q "SELECT member_id FROM portal_members WHERE email = 'taro.yamada@example.invalid';")"
psql_q "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT log_id, actor, endpoint, decision, reason, returned_count, bulk_alert FROM ops_audit_log WHERE log_id > ${pre_max}) t;" > "$TMP_DIR/audit_new.json"
psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM ops_audit_log t;" > "$TMP_DIR/audit_all.json"
python3 - "$TMP_DIR/audit_new.json" "$TMP_DIR/audit_all.json" "$EXPORTED" "$YAMADA_ID" "$MEMBER_TOKEN" "$OPS_TOKEN" "$RUN_ID" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]")
all_text = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
exported, yamada_id, member_token, ops_token, run_id = int(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6], sys.argv[7]
got = [(r["actor"], r["decision"], r["returned_count"], r["bulk_alert"]) for r in rows]
want = [("anonymous", "denied", 0, False), ("unknown-token", "denied", 0, False),
        (f"member:{yamada_id}", "denied", 0, False), ("ops", "allowed", exported, True)]
if got != want:
    print(f"FAIL: audit rows mismatch\n got={got}\nwant={want}", file=sys.stderr); sys.exit(1)
if any(r["endpoint"] != "/ops/api/members/export" or not r["reason"] for r in rows):
    print("FAIL: audit rows must carry the endpoint and a reason", file=sys.stderr); sys.exit(1)
for marker in ("山田 太郎", "高橋 美咲", "鈴木 一郎", "@example.invalid", "090-0000-", "サンプル区",
               member_token, ops_token, f"junk-{run_id}", "LabDemoPass", "scrypt$"):
    if marker in all_text:
        print(f"FAIL: audit log contains personal data or a credential ({marker[:6]}...)", file=sys.stderr); sys.exit(1)
print(f"PASS [4]: 4 requests -> 4 audit rows in order (3 denied, 1 allowed with returned_count={exported} and bulk_alert), no personal data or credentials.")
PY
for stmt in "DELETE FROM ops_audit_log" "UPDATE ops_audit_log SET reason = 'x'" "SELECT count(*) FROM ops_audit_log"; do
  if out="$(docker compose exec -T -e PGPASSWORD=lab_app_demo_pass db psql -h 127.0.0.1 -U lab_app -d lab_portal -v ON_ERROR_STOP=1 -t -A -c "$stmt" 2>&1)"; then
    fail "app role must not be able to run: ${stmt}"
  fi
  if ! printf '%s' "$out" | grep -q "permission denied for table ops_audit_log"; then
    fail "expected permission denied for '${stmt}', got: ${out}"
  fi
done
if ! docker compose exec -T -e PGPASSWORD=lab_app_demo_pass db psql -h 127.0.0.1 -U lab_app -d lab_portal -v ON_ERROR_STOP=1 -t -A -c "SELECT count(*) FROM portal_jobs" > /dev/null 2>&1; then
  fail "positive control: app role should still read portal_jobs"
fi
echo "PASS [4b]: the app role can only INSERT into ops_audit_log (DELETE/UPDATE/SELECT -> permission denied)."

echo "ALL FIX VERIFICATION CHECKS PASSED"
