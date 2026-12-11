"""教材用の在宅ワーク求人ポータル（架空）。

solution ブランチ＝多層修正済みの構成。実在のシステムを再現したものではありません。
  層1（設定）    ：運用コンソールは常に認証必須（認証を無効にする設定を廃止。トークン未設定なら全件拒否）
  層2（保持）    ：退会時に物理削除。論理削除の行は起動時と定期処理で物理削除
  層3（保存方式）：パスワードはソルト付き scrypt。旧方式の値は起動時に包み直し、ログイン時に入れ替える
  層4（監視）    ：書き出しの許可・拒否を個人情報なしで ops_audit_log に記録し、大量書き出しに印を付ける
"""
import hashlib
import logging
import os
import re
import secrets
import threading
from contextlib import asynccontextmanager
from datetime import date

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

SERVICE_ID = "jusnity-remote-work-portal-lab"
VARIANT = "hardened-solution"
DSN = os.environ["DATABASE_URL"]

OPS_TOKEN = os.environ.get("LAB_OPS_TOKEN", "")
PURGE_INTERVAL_SEC = max(1, int(os.environ.get("LAB_PURGE_INTERVAL_SEC", "5")))
BULK_EXPORT_THRESHOLD = max(1, int(os.environ.get("LAB_BULK_EXPORT_THRESHOLD", "3")))
EXPORT_ENDPOINT = "/ops/api/members/export"

log = logging.getLogger("lab_portal")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


def db():
    return psycopg.connect(DSN, autocommit=True, row_factory=dict_row)


# --- 層3：パスワードの保存方式 ------------------------------------------------
SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_LEN = 2**14, 8, 5, 32
LEGACY_SHA256_RE = re.compile(r"[0-9a-f]{64}")


def _scrypt(secret: bytes, salt: bytes, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P, dklen: int = SCRYPT_LEN) -> bytes:
    return hashlib.scrypt(secret, salt=salt, n=n, r=r, p=p, dklen=dklen)


def _encode(kind: str, secret: bytes) -> str:
    salt = secrets.token_bytes(16)
    return f"{kind}${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${_scrypt(secret, salt).hex()}"


def hash_password(password: str) -> str:
    return _encode("scrypt", password.encode("utf-8"))


def wrap_legacy_sha256(legacy_hex: str) -> str:
    """旧方式（ソルトなし SHA-256）の値を scrypt で包む。平文が無くても移行できる。"""
    return _encode("scrypt-sha256", legacy_hex.encode("ascii"))


_DUMMY_HASH = hash_password(secrets.token_hex(16))


def verify_password(password: str, stored: str) -> tuple[bool, bool]:
    """(一致したか, 新方式へ入れ替えが要るか) を返す。素の SHA-256 は受け付けない。"""
    parts = stored.split("$")
    if len(parts) != 6 or parts[0] not in ("scrypt", "scrypt-sha256"):
        return False, False
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt, expected = bytes.fromhex(parts[4]), bytes.fromhex(parts[5])
        if n <= 0 or r <= 0 or p <= 0 or not salt or not expected:
            return False, False
        if parts[0] == "scrypt":
            secret = password.encode("utf-8")
        else:
            secret = hashlib.sha256(password.encode("utf-8")).hexdigest().encode("ascii")
        derived = _scrypt(secret, salt, n, r, p, len(expected))
    except (ValueError, OverflowError):
        return False, False
    ok = secrets.compare_digest(derived, expected)
    return ok, ok and parts[0] != "scrypt"


def migrate_legacy_hashes() -> int:
    with db() as conn:
        rows = conn.execute(
            "SELECT member_id, password_hash FROM portal_members WHERE password_hash !~ '^scrypt(-sha256)?[$]'"
        ).fetchall()
        n = 0
        for row in rows:
            if LEGACY_SHA256_RE.fullmatch(row["password_hash"]):
                conn.execute(
                    "UPDATE portal_members SET password_hash = %s WHERE member_id = %s",
                    (wrap_legacy_sha256(row["password_hash"]), row["member_id"]),
                )
            else:
                # 形式が分からない値はログインに使えない値へ置き換える（本人はパスワード再設定が必要）
                conn.execute(
                    "UPDATE portal_members SET password_hash = %s WHERE member_id = %s",
                    (hash_password(secrets.token_hex(32)), row["member_id"]),
                )
            n += 1
    if n:
        log.info("password hash migration: rewrapped=%d", n)
    return n


# --- 層2：退会者データの物理削除 ----------------------------------------------
def purge_withdrawn_members() -> int:
    """論理削除の行（withdrawn_at あり、または status が active 以外）を物理削除する。
    セッション・応募・メッセージは外部キーの ON DELETE CASCADE で一緒に消える。"""
    with db() as conn:
        n = conn.execute(
            "DELETE FROM portal_members WHERE withdrawn_at IS NOT NULL OR status <> 'active'"
        ).rowcount
    if n:
        log.info("retention purge: deleted_members=%d", n)
    return n


_stop = threading.Event()


def _purge_loop() -> None:
    while not _stop.wait(PURGE_INTERVAL_SEC):
        try:
            purge_withdrawn_members()
        except Exception:  # 次の周期で再試行する
            log.exception("retention purge failed")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    purge_withdrawn_members()
    migrate_legacy_hashes()
    t = threading.Thread(target=_purge_loop, name="retention-purge", daemon=True)
    t.start()
    yield
    _stop.set()


app = FastAPI(title="Lab Remote Work Portal", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def session_member(token: str) -> dict | None:
    with db() as conn:
        return conn.execute(
            """
            SELECT m.member_id, m.full_name, m.email
              FROM portal_sessions s JOIN portal_members m USING (member_id)
             WHERE s.token_digest = %s AND m.withdrawn_at IS NULL AND m.status = 'active'
            """,
            (token_digest(token),),
        ).fetchone()


def current_member(authorization: str | None) -> dict:
    token = bearer(authorization)
    row = session_member(token) if token else None
    if not row:
        raise HTTPException(status_code=401, detail="authentication required")
    return row


class RegisterIn(BaseModel):
    email: str
    password: str
    full_name: str
    full_name_kana: str = ""
    birth_date: date | None = None
    gender: str = ""
    phone: str = ""
    postal_code: str = ""
    address: str = ""
    career_summary: str = ""


class LoginIn(BaseModel):
    email: str
    password: str


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM portal_members").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "members_seeded": n}


@app.get("/api/jobs")
def list_jobs():
    with db() as conn:
        rows = conn.execute(
            "SELECT job_id, title, work_style, hourly_wage_yen FROM portal_jobs ORDER BY job_id"
        ).fetchall()
    return {"count": len(rows), "jobs": rows}


@app.post("/api/register", status_code=201)
def register(body: RegisterIn):
    if "@" not in body.email or len(body.password) < 8 or not body.full_name.strip():
        raise HTTPException(status_code=422, detail="invalid input")
    try:
        with db() as conn:
            row = conn.execute(
                """
                INSERT INTO portal_members
                    (email, password_hash, full_name, full_name_kana, birth_date, gender,
                     phone, postal_code, address, career_summary)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING member_id
                """,
                (
                    body.email, hash_password(body.password), body.full_name, body.full_name_kana,
                    body.birth_date, body.gender, body.phone, body.postal_code, body.address,
                    body.career_summary,
                ),
            ).fetchone()
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="already registered")
    return {"member_id": row["member_id"]}


@app.post("/api/login")
def login(body: LoginIn):
    with db() as conn:
        row = conn.execute(
            """
            SELECT member_id, password_hash FROM portal_members
             WHERE lower(email) = lower(%s) AND withdrawn_at IS NULL AND status = 'active'
            """,
            (body.email,),
        ).fetchone()
        ok, needs_rehash = verify_password(body.password, row["password_hash"] if row else _DUMMY_HASH)
        if not row or not ok:
            raise HTTPException(status_code=401, detail="invalid credentials")
        if needs_rehash:
            conn.execute(
                "UPDATE portal_members SET password_hash = %s WHERE member_id = %s",
                (hash_password(body.password), row["member_id"]),
            )
        token = secrets.token_urlsafe(24)
        conn.execute(
            "INSERT INTO portal_sessions (token_digest, member_id) VALUES (%s, %s)",
            (token_digest(token), row["member_id"]),
        )
    return {"token": token, "member_id": row["member_id"]}


@app.get("/api/me")
def me(authorization: str | None = Header(default=None)):
    m = current_member(authorization)
    return {"member_id": m["member_id"], "full_name": m["full_name"], "email": m["email"]}


@app.post("/api/me/withdraw")
def withdraw(authorization: str | None = Header(default=None)):
    m = current_member(authorization)
    with db() as conn:
        # 層2：会員行を物理削除する。セッション・応募・メッセージは ON DELETE CASCADE で消える
        conn.execute("DELETE FROM portal_members WHERE member_id = %s", (m["member_id"],))
    return {"withdrawn": True, "personal_data_deleted": True}


# --- 層1・層4：運用コンソール ------------------------------------------------
def write_audit(actor: str, decision: str, reason: str, returned_count: int = 0) -> None:
    bulk = decision == "allowed" and returned_count >= BULK_EXPORT_THRESHOLD
    with db() as conn:
        conn.execute(
            """
            INSERT INTO ops_audit_log (actor, endpoint, decision, reason, returned_count, bulk_alert)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (actor, EXPORT_ENDPOINT, decision, reason, returned_count, bulk),
        )
    if bulk:
        log.warning("BULK_EXPORT_ALERT actor=%s returned_count=%d threshold=%d", actor, returned_count, BULK_EXPORT_THRESHOLD)


def deny(actor: str, reason: str, status: int) -> JSONResponse:
    write_audit(actor, "denied", reason)
    return JSONResponse(
        status_code=status,
        content={"detail": "ops authentication required" if status == 401 else "forbidden"},
        headers={"Cache-Control": "no-store"},
    )


@app.get(EXPORT_ENDPOINT)
def ops_export_members(authorization: str | None = Header(default=None)):
    """運用担当向けの会員一覧の書き出し（運用トークン必須）。"""
    token = bearer(authorization)
    if token is None:
        return deny("anonymous", "missing_or_malformed_credentials", 401)
    if len(OPS_TOKEN) < 16 or not secrets.compare_digest(token.encode("utf-8"), OPS_TOKEN.encode("utf-8")):
        member = session_member(token)
        if member:
            return deny(f"member:{member['member_id']}", "member_session_is_not_ops", 403)
        return deny("unknown-token", "invalid_ops_token", 401)

    with db() as conn:
        rows = conn.execute(
            """
            SELECT member_id, email, full_name, full_name_kana, birth_date, gender, phone,
                   postal_code, address, career_summary, created_at
              FROM portal_members
             WHERE withdrawn_at IS NULL AND status = 'active'
             ORDER BY member_id
            """
        ).fetchall()
    # 記録できなければ書き出さない（fail-closed）
    write_audit("ops", "allowed", "ops_token", len(rows))
    return JSONResponse(
        content={"count": len(rows), "members": jsonable(rows)},
        headers={"Cache-Control": "no-store"},
    )


def jsonable(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        out.append({k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in r.items()})
    return out
