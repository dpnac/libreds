-- Single sign-on: LibreDS drives Ory Hydra (OpenID Connect / OAuth 2.0)
-- and answers its login, consent and logout requests for the directory
-- users. Hydra keeps its own tables in the schema "hydra" of this
-- database (created by libreds when the SSO starts, filled by Hydra's own
-- migrations).

-- One row. Secrets are sealed with the instance key (secretbox).
CREATE TABLE sso_settings (
    id            boolean PRIMARY KEY DEFAULT true CHECK (id),
    enabled       boolean NOT NULL DEFAULT false,
    -- Public base URL (https://host) of the console serving the SSO.
    issuer        text NOT NULL DEFAULT '',
    secrets       bytea,
    -- A second factor is required to sign in to the applications.
    require_mfa   boolean NOT NULL DEFAULT true,
    session_hours integer NOT NULL DEFAULT 8 CHECK (session_hours BETWEEN 1 AND 720),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
INSERT INTO sso_settings DEFAULT VALUES;

-- Applications (OpenID Connect clients) and service accounts (OAuth 2.0
-- client credentials). LibreDS is the reference: Hydra's clients are
-- reconciled from these rows. The secret is never stored here (Hydra
-- keeps a hash); only its last characters, to recognise it.
CREATE TABLE sso_clients (
    id                     text PRIMARY KEY,      -- Hydra client_id
    name                   text NOT NULL,
    kind                   text NOT NULL CHECK (kind IN ('web', 'spa', 'service')),
    redirect_uris          text[] NOT NULL DEFAULT '{}',
    post_logout_uris       text[] NOT NULL DEFAULT '{}',
    backchannel_logout_uri text NOT NULL DEFAULT '',
    -- Address opened from "Mes applications"; empty: the origin of the
    -- first redirect URI.
    home_url               text NOT NULL DEFAULT '',
    -- Directory groups (objectGUID) whose members may sign in, nested
    -- groups included; empty: every user.
    allowed_groups         uuid[] NOT NULL DEFAULT '{}',
    -- Service accounts: the LibreDS permissions their tokens carry.
    scopes                 text[] NOT NULL DEFAULT '{}',
    enabled                boolean NOT NULL DEFAULT true,
    secret_hint            text NOT NULL DEFAULT '',
    -- The client had to be created again in Hydra: its secret is new and
    -- unknown, an administrator must generate another one.
    secret_lost            boolean NOT NULL DEFAULT false,
    created_at             timestamptz NOT NULL DEFAULT now(),
    created_by             text NOT NULL,
    updated_at             timestamptz NOT NULL DEFAULT now(),
    last_used_at           timestamptz,
    sync_error             text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX sso_clients_name_idx ON sso_clients (lower(name), kind);

-- Sign-in sessions of directory users (applications and "Mon espace").
-- The cookie holds lds_ses_<id>_<secret>; only the SHA-256 of the secret
-- is stored.
CREATE TABLE user_sessions (
    id            text PRIMARY KEY,
    secret_hash   bytea NOT NULL,
    user_id       uuid NOT NULL,                -- directory objectGUID
    user_login    text NOT NULL,
    -- mfa: password checked, second factor expected; enroll: a second
    -- factor must be set up; password: the password must be changed;
    -- full: signed in.
    stage         text NOT NULL CHECK (stage IN ('mfa', 'enroll', 'password', 'full')),
    methods       text[] NOT NULL DEFAULT '{}', -- pwd, otp, recovery
    hydra_sid     text NOT NULL DEFAULT '',     -- Hydra login session
    apps          text[] NOT NULL DEFAULT '{}', -- client ids signed in to
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    ip            text NOT NULL DEFAULT '',
    user_agent    text NOT NULL DEFAULT ''
);
CREATE INDEX user_sessions_user_idx ON user_sessions (user_id);
CREATE INDEX user_sessions_expires_idx ON user_sessions (expires_at);

-- Second factor of directory users (TOTP and recovery codes).
CREATE TABLE user_mfa (
    user_id        uuid PRIMARY KEY,
    user_login     text NOT NULL,
    totp_secret    bytea,                  -- sealed
    totp_pending   bytea,                  -- sealed, being set up
    totp_enabled   boolean NOT NULL DEFAULT false,
    totp_last_step bigint NOT NULL DEFAULT 0,
    recovery_codes bytea[] NOT NULL DEFAULT '{}', -- SHA-256 of unused codes
    enabled_at     timestamptz,
    updated_at     timestamptz NOT NULL DEFAULT now()
);
