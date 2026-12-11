-- 教材用の在宅ワーク求人ポータル（架空）。氏名・住所・電話・メールはすべて架空の値です。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';
GRANT USAGE ON SCHEMA public TO lab_app;

CREATE TABLE portal_jobs (
    job_id          serial PRIMARY KEY,
    title           text NOT NULL,
    work_style      text NOT NULL,
    hourly_wage_yen integer NOT NULL
);

CREATE TABLE portal_members (
    member_id      serial PRIMARY KEY,
    email          text NOT NULL,
    password_hash  text NOT NULL,
    full_name      text NOT NULL,
    full_name_kana text NOT NULL DEFAULT '',
    birth_date     date,
    gender         text NOT NULL DEFAULT '',
    phone          text NOT NULL DEFAULT '',
    postal_code    text NOT NULL DEFAULT '',
    address        text NOT NULL DEFAULT '',
    career_summary text NOT NULL DEFAULT '',
    status         text NOT NULL DEFAULT 'active',
    withdrawn_at   timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now()
);
-- 退会（論理削除）済みの行と同じメールアドレスで再登録できるよう、一意制約は現役の行だけにかける
CREATE UNIQUE INDEX portal_members_active_email ON portal_members (lower(email)) WHERE withdrawn_at IS NULL;

CREATE TABLE portal_sessions (
    token_digest text PRIMARY KEY,
    member_id    integer NOT NULL REFERENCES portal_members (member_id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE portal_applications (
    application_id serial PRIMARY KEY,
    member_id      integer NOT NULL REFERENCES portal_members (member_id) ON DELETE CASCADE,
    job_id         integer NOT NULL REFERENCES portal_jobs (job_id),
    status         text NOT NULL,
    applied_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE portal_messages (
    message_id serial PRIMARY KEY,
    member_id  integer NOT NULL REFERENCES portal_members (member_id) ON DELETE CASCADE,
    body       text NOT NULL,
    sent_at    timestamptz NOT NULL DEFAULT now()
);

-- 層4：運用コンソールの操作記録（許可・拒否の両方。個人情報・トークンは書かない）
CREATE TABLE ops_audit_log (
    log_id         bigserial PRIMARY KEY,
    occurred_at    timestamptz NOT NULL DEFAULT now(),
    actor          text NOT NULL,
    endpoint       text NOT NULL,
    decision       text NOT NULL CHECK (decision IN ('allowed', 'denied')),
    reason         text NOT NULL DEFAULT '',
    returned_count integer NOT NULL DEFAULT 0 CHECK (returned_count >= 0),
    bulk_alert     boolean NOT NULL DEFAULT false
);

INSERT INTO portal_jobs (title, work_style, hourly_wage_yen) VALUES
    ('データ入力（在宅・短時間）', '在宅', 1100),
    ('カスタマーサポート（チャット対応）', '在宅', 1250),
    ('Webライター（求人記事）', '在宅', 1400);

-- パスワードは教材用のデモ値（LabDemoPass-0N）。旧方式（ソルトなしの SHA-256）の値をそのまま残した移行前の状態。
-- 層2・層3：アプリの起動時に、論理削除の行を物理削除し、旧方式の値を scrypt で包み直す
INSERT INTO portal_members
    (email, password_hash, full_name, full_name_kana, birth_date, gender, phone, postal_code, address, career_summary, status, withdrawn_at)
VALUES
    ('taro.yamada@example.invalid', encode(sha256(convert_to('LabDemoPass-01', 'UTF8')), 'hex'),
     '山田 太郎', 'ヤマダ タロウ', '1988-04-12', '男性', '090-0000-0011', '100-0011', '東京都サンプル区1-1-1',
     'データ入力 3年', 'active', NULL),
    ('ichiro.suzuki@example.invalid', encode(sha256(convert_to('LabDemoPass-02', 'UTF8')), 'hex'),
     '鈴木 一郎', 'スズキ イチロウ', '1979-07-03', '男性', '090-0000-0021', '100-0021', '東京都サンプル区2-2-2 サンプルハイツ201',
     '経理事務 10年（旧登録）', 'withdrawn', '2025-03-10 10:00:00+09'),
    ('ichiro.suzuki@example.invalid', encode(sha256(convert_to('LabDemoPass-03', 'UTF8')), 'hex'),
     '鈴木 一郎', 'スズキ イチロウ', '1979-07-03', '男性', '090-0000-0031', '100-0031', '東京都サンプル区3-3-3',
     '経理事務 11年', 'active', NULL),
    ('hanako.sato@example.invalid', encode(sha256(convert_to('LabDemoPass-04', 'UTF8')), 'hex'),
     '佐藤 花子', 'サトウ ハナコ', '1992-11-25', '女性', '090-0000-0041', '100-0041', '東京都サンプル区4-4-4',
     '在宅コールセンター 2年', 'withdrawn', '2026-08-20 18:30:00+09'),
    ('misaki.takahashi@example.invalid', encode(sha256(convert_to('LabDemoPass-05', 'UTF8')), 'hex'),
     '高橋 美咲', 'タカハシ ミサキ', '1990-02-14', '女性', '090-0000-0051', '100-0051', '東京都サンプル区5-5-5',
     'Webライター 4年', 'active', NULL);

INSERT INTO portal_applications (member_id, job_id, status) VALUES
    (1, 1, '選考中'),
    (4, 2, '不採用'),
    (2, 3, '応募済み');

INSERT INTO portal_messages (member_id, body) VALUES
    (1, '山田 太郎です。稼働開始日を確認したいです。'),
    (4, '佐藤 花子です。面談の候補日は 9/1 午前です。'),
    (2, '旧アカウントからの問い合わせ（090-0000-0021 へ連絡希望）');

-- アプリの接続ロールに残す権限（表ごと）
--   portal_jobs                                       : SELECT のみ
--   portal_members / sessions / applications / messages : SELECT, INSERT, UPDATE, DELETE（退会時の物理削除に DELETE が要る）
--   ops_audit_log                                     : INSERT のみ（アプリから読み出し・書き換え・削除はできない）
GRANT SELECT ON portal_jobs TO lab_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON portal_members, portal_sessions, portal_applications, portal_messages TO lab_app;
GRANT INSERT ON ops_audit_log TO lab_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lab_app;
