-- 教材用の架空データのみ。実在の組織・利用者・回線・電話番号ではありません。
-- main ブランチ：脆弱構成（監視用アカウントが管理者ロール、回線は初期パスワード・登録元自由・国際発信許可、監査は不足）

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ===== 管理コンソール側（テナントの構内交換機を預かる管理画面） =====
CREATE TABLE tenants (
    tenant_id   integer PRIMARY KEY,
    tenant_name text    NOT NULL
);

CREATE TABLE console_users (
    user_id         serial  PRIMARY KEY,
    username        text    NOT NULL UNIQUE,
    display_name    text    NOT NULL,
    account_kind    text    NOT NULL CHECK (account_kind IN ('human', 'service')),
    role            text    NOT NULL CHECK (role IN ('admin', 'monitor')),
    password_hash   text    NOT NULL,
    login_enabled   boolean NOT NULL DEFAULT TRUE,
    mfa_totp_secret text    -- 列はあるが main のログイン処理は確認していない
);

-- 構内交換機が回線サービスへ登録するための回線認証情報（構内交換機が使うため復元できる形で持つ）
CREATE TABLE trunk_configs (
    tenant_id           integer     PRIMARY KEY REFERENCES tenants (tenant_id),
    trunk_username      text        NOT NULL UNIQUE,
    trunk_password      text        NOT NULL,
    password_updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE console_audit_log (
    audit_id   bigserial   PRIMARY KEY,
    at         timestamptz NOT NULL DEFAULT now(),
    actor      text,
    actor_kind text        NOT NULL,
    entry      text        NOT NULL,
    action     text        NOT NULL,
    target     text        NOT NULL,
    decision   text        NOT NULL
);

-- ===== 模擬の回線サービス側（回線の認証・発信要求の受付） =====
CREATE TABLE carrier_trunks (
    trunk_username      text    PRIMARY KEY,
    password            text    NOT NULL,
    password_is_initial boolean NOT NULL,
    allowed_source_host text,                         -- NULL = 登録元を問わない
    intl_enabled        boolean NOT NULL DEFAULT TRUE -- 国際発信が既定で許可
);

CREATE TABLE carrier_registrations (
    registration_id text        PRIMARY KEY,
    trunk_username  text        NOT NULL REFERENCES carrier_trunks (trunk_username),
    source_kind     text        NOT NULL,
    source_addr     text        NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);

-- 発信の記録（main は受け付けた発信だけを残し、拒否・登録・変更の試行は残さない）
CREATE TABLE carrier_events (
    event_id       bigserial   PRIMARY KEY,
    at             timestamptz NOT NULL DEFAULT now(),
    kind           text        NOT NULL,
    trunk_username text,
    source_kind    text        NOT NULL,
    destination    text,
    decision       text        NOT NULL
);

-- ===== 架空データ =====
INSERT INTO tenants (tenant_id, tenant_name) VALUES
    (101, 'サンプル商事（架空）'),
    (102, 'テスト物産（架空）'),
    (103, 'デモ工業（架空）');

INSERT INTO console_users (username, display_name, account_kind, role, password_hash, login_enabled, mfa_totp_secret) VALUES
    ('ops-admin',   '山田 太郎（運用担当・架空）', 'human',   'admin', crypt('Ops-Admin-Demo-Pass-2026', gen_salt('bf', 8)), TRUE, 'KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TF'),
    -- 脆弱：外部の監視サービスに登録する監視用アカウントが、人の管理者と同じ管理者ロールでログインできる
    ('svc-monitor', '外部監視サービス用（架空）',  'service', 'admin', crypt('Monitor-Demo-Pass-2026',   gen_salt('bf', 8)), TRUE, NULL);

INSERT INTO trunk_configs (tenant_id, trunk_username, trunk_password) VALUES
    (101, 'trunk-a-101', 'Init-101-Trunk'),
    (102, 'trunk-b-102', 'Rotated-102-Demo-Kx7p'),
    (103, 'trunk-c-103', 'Init-103-Trunk');

-- 脆弱：101・103 は初期パスワードのまま有効。登録元の制限なし。国際発信が許可。
INSERT INTO carrier_trunks (trunk_username, password, password_is_initial, allowed_source_host, intl_enabled) VALUES
    ('trunk-a-101', 'Init-101-Trunk',        TRUE,  NULL, TRUE),
    ('trunk-b-102', 'Rotated-102-Demo-Kx7p', FALSE, NULL, TRUE),
    ('trunk-c-103', 'Init-103-Trunk',        TRUE,  NULL, TRUE);

-- ===== 接続ロール（サービスごとに分ける） =====
CREATE ROLE console_app LOGIN PASSWORD 'console_app_demo_pass';
CREATE ROLE carrier_app LOGIN PASSWORD 'carrier_app_demo_pass';

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO console_app, carrier_app;

GRANT SELECT ON tenants, console_users, trunk_configs TO console_app;
GRANT UPDATE (trunk_password, password_updated_at) ON trunk_configs TO console_app;
-- 脆弱：監査表を書き換え・削除できる
GRANT SELECT, INSERT, UPDATE, DELETE ON console_audit_log TO console_app;
GRANT USAGE, SELECT ON SEQUENCE console_audit_log_audit_id_seq TO console_app;

GRANT SELECT, UPDATE ON carrier_trunks TO carrier_app;
GRANT SELECT, INSERT, DELETE ON carrier_registrations TO carrier_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON carrier_events TO carrier_app;
GRANT USAGE, SELECT ON SEQUENCE carrier_events_event_id_seq TO carrier_app;
