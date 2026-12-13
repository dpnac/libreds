-- Domain controllers managed through the libreds-dc companion: enrollment,
-- jobs pulled by the companion (provision, join, SYSVOL), health reports,
-- and the directory service account used by the LDAPS connector.

ALTER TABLE domain_controllers DROP CONSTRAINT domain_controllers_status_check;
ALTER TABLE domain_controllers
    ADD CONSTRAINT domain_controllers_status_check
        CHECK (status IN ('planned', 'enrolled', 'installing', 'active', 'failed')),
    -- One-time enrollment token (SHA-256), valid until enroll_expires_at.
    ADD COLUMN enroll_token_hash bytea UNIQUE,
    ADD COLUMN enroll_expires_at timestamptz,
    -- Companion secret (SHA-256) sent as a bearer token.
    ADD COLUMN secret_hash       bytea UNIQUE,
    ADD COLUMN enrolled_at       timestamptz,
    ADD COLUMN last_seen_at      timestamptz,
    ADD COLUMN facts             jsonb NOT NULL DEFAULT '{}',
    ADD COLUMN health            jsonb NOT NULL DEFAULT '{}',
    -- PEM CA certificate of the controller's LDAPS listener.
    ADD COLUMN ca_cert           text NOT NULL DEFAULT '',
    ADD COLUMN error             text NOT NULL DEFAULT '',
    ADD COLUMN updated_at        timestamptz NOT NULL DEFAULT now();

CREATE TABLE dc_jobs (
    id            bigserial PRIMARY KEY,
    controller_id uuid NOT NULL REFERENCES domain_controllers (id) ON DELETE CASCADE,
    kind          text NOT NULL,
    -- Sealed JSON: payloads carry passwords.
    payload       bytea NOT NULL,
    status        text NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending', 'running', 'done', 'failed')),
    output        text NOT NULL DEFAULT '',
    error         text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    started_at    timestamptz,
    finished_at   timestamptz
);
CREATE INDEX dc_jobs_open ON dc_jobs (controller_id, id) WHERE status IN ('pending', 'running');

-- Credentials of the directory (single row). Passwords are sealed with the
-- instance master key.
CREATE TABLE directory_credentials (
    id             boolean PRIMARY KEY DEFAULT true CHECK (id),
    -- Service account used for LDAPS binds.
    bind_user      text NOT NULL DEFAULT '',
    bind_password  bytea,
    -- Password of the built-in Administrator, kept until shown once.
    admin_password bytea,
    -- Shared secret of the SYSVOL rsync module.
    sysvol_secret  bytea,
    updated_at     timestamptz NOT NULL DEFAULT now()
);
