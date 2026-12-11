"""教材用の在宅ワーク求人ポータル（架空）。

main ブランチ＝脆弱性のある構成。実在のシステムを再現したものではありません。
"""
import hashlib
import os
import secrets
from datetime import date

import psycopg
from fastapi import FastAPI, Header, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel

SERVICE_ID = "jusnity-remote-work-portal-lab"
VARIANT = "vulnerable-main"
DSN = os.environ["DATABASE_URL"]

# 運用コンソールの認証設定。未設定のときも "disabled"（認証なし）になる
OPS_AUTH_MODE = os.environ.get("LAB_OPS_AUTH_MODE", "disabled")
OPS_TOKEN = os.environ.get("LAB_OPS_TOKEN", "")

app = FastAPI(title="Lab Remote Work Portal", docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DSN, autocommit=True, row_factory=dict_row)


# --- パスワード（ソルトなしの SHA-256） ---------------------------------------
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def verify_password(password: str, stored: str) -> bool:
    return secrets.compare_digest(hash_password(password), stored)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def current_member(authorization: str | None) -> dict:
    token = bearer(authorization)
    if not token:
        raise HTTPException(status_code=401, detail="authentication required")
    with db() as conn:
        row = conn.execute(
            """
            SELECT m.member_id, m.full_name, m.email
              FROM portal_sessions s JOIN portal_members m USING (member_id)
             WHERE s.token_digest = %s AND m.withdrawn_at IS NULL
            """,
            (token_digest(token),),
        ).fetchone()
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
            "SELECT member_id, password_hash FROM portal_members WHERE lower(email) = lower(%s) AND withdrawn_at IS NULL",
            (body.email,),
        ).fetchone()
        if not row or not verify_password(body.password, row["password_hash"]):
            raise HTTPException(status_code=401, detail="invalid credentials")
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
        # 退会は論理削除だけ。氏名・連絡先・職務経歴・パスワードのハッシュ値は残り続ける
        conn.execute(
            "UPDATE portal_members SET status = 'withdrawn', withdrawn_at = now() WHERE member_id = %s",
            (m["member_id"],),
        )
    return {"withdrawn": True}


@app.get("/ops/api/members/export")
def ops_export_members(authorization: str | None = Header(default=None)):
    """運用担当向けの会員一覧の書き出し。"""
    if OPS_AUTH_MODE != "disabled":
        token = bearer(authorization)
        if not token or not OPS_TOKEN or not secrets.compare_digest(token, OPS_TOKEN):
            raise HTTPException(status_code=401, detail="ops authentication required")
    with db() as conn:
        rows = conn.execute("SELECT * FROM portal_members ORDER BY member_id").fetchall()
    return {"count": len(rows), "members": rows}
