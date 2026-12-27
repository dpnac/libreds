-- Passkeys (WebAuthn) of the directory users, and temporary access
-- passes given by an administrator to register a method without a
-- password.

-- A session opened with a temporary access pass is at stage setup.
ALTER TABLE user_sessions DROP CONSTRAINT user_sessions_stage_check;
ALTER TABLE user_sessions ADD CONSTRAINT user_sessions_stage_check
    CHECK (stage IN ('mfa', 'enroll', 'password', 'full', 'setup'));

-- Passkeys can be turned off for the whole single sign-on.
ALTER TABLE sso_settings ADD COLUMN passkeys boolean NOT NULL DEFAULT true;

-- A passkey of a user: the public key and what the WebAuthn library
-- needs to check an assertion (go-webauthn Credential, JSON). No secret.
CREATE TABLE user_passkeys (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       uuid NOT NULL,               -- directory objectGUID
    user_login    text NOT NULL,
    credential_id bytea NOT NULL UNIQUE,
    credential    jsonb NOT NULL,
    -- Relying party (host of the SSO address) the passkey belongs to.
    rp_id         text NOT NULL,
    name          text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    aaguid        text NOT NULL DEFAULT '',
    -- The passkey may be synchronised between devices (backup eligible).
    synced        boolean NOT NULL DEFAULT false,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz
);
CREATE INDEX user_passkeys_user_idx ON user_passkeys (user_id);

-- WebAuthn ceremonies in progress (challenge and options), used once.
-- register and mfa belong to a sign-in session; login (passkey without
-- a user name) to whoever holds the id.
CREATE TABLE webauthn_ceremonies (
    id          text PRIMARY KEY,
    kind        text NOT NULL CHECK (kind IN ('register', 'mfa', 'login')),
    session_id  text,
    user_id     uuid,
    data        jsonb NOT NULL,
    expires_at  timestamptz NOT NULL
);
CREATE INDEX webauthn_ceremonies_expires_idx ON webauthn_ceremonies (expires_at);

-- Temporary access pass: one per user, used once, 1 to 8 hours. Only the
-- SHA-256 of the code is kept.
CREATE TABLE temporary_access_passes (
    user_id     uuid PRIMARY KEY,
    user_login  text NOT NULL,
    code_hash   bytea NOT NULL,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    starts_at   timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL CHECK (expires_at > starts_at),
    failures    integer NOT NULL DEFAULT 0
);
