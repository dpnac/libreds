-- LibreDS initial schema: administrator accounts, sessions, RBAC,
-- audit trail and task queue.

CREATE TABLE accounts (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username             text NOT NULL CHECK (username ~ '^[a-z0-9][a-z0-9._-]{1,62}$'),
    display_name         text NOT NULL DEFAULT '',
    email                text NOT NULL DEFAULT '',
    source               text NOT NULL DEFAULT 'local' CHECK (source IN ('local')),
    password_hash        text NOT NULL,
    password_changed_at  timestamptz NOT NULL DEFAULT now(),
    must_change_password boolean NOT NULL DEFAULT false,
    -- TOTP shared secret sealed with the instance master key (AES-256-GCM).
    totp_secret          bytea,
    totp_enabled         boolean NOT NULL DEFAULT false,
    -- Last accepted TOTP time step, to refuse code replay.
    totp_last_step       bigint NOT NULL DEFAULT 0,
    disabled             boolean NOT NULL DEFAULT false,
    failed_logins        integer NOT NULL DEFAULT 0,
    locked_until         timestamptz,
    last_login_at        timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX accounts_username_key ON accounts (username);

-- Single-use recovery codes, stored as SHA-256 digests only.
CREATE TABLE recovery_codes (
    account_id uuid NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    code_hash  bytea NOT NULL,
    used_at    timestamptz,
    PRIMARY KEY (account_id, code_hash)
);

-- Console sessions. Only the SHA-256 digest of the cookie token is kept.
CREATE TABLE sessions (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash   bytea NOT NULL UNIQUE,
    account_id   uuid NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    -- mfa: password accepted, TOTP expected; enroll: TOTP enrollment
    -- required; password: password change required; full: signed in.
    stage        text NOT NULL CHECK (stage IN ('mfa', 'enroll', 'password', 'full')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    ip           text NOT NULL DEFAULT '',
    user_agent   text NOT NULL DEFAULT ''
);
CREATE INDEX sessions_account_idx ON sessions (account_id);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

-- Roles are defined in code; built-in rows are synchronised at startup.
CREATE TABLE roles (
    id          text PRIMARY KEY CHECK (id ~ '^[a-z][a-z0-9_]{1,62}$'),
    name        text NOT NULL,
    description text NOT NULL DEFAULT '',
    builtin     boolean NOT NULL DEFAULT false,
    permissions text[] NOT NULL DEFAULT '{}'
);

CREATE TABLE role_assignments (
    account_id uuid NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    role_id    text NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    -- '*' for the whole directory; an OU DN once delegation lands.
    scope      text NOT NULL DEFAULT '*',
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by uuid REFERENCES accounts (id) ON DELETE SET NULL,
    PRIMARY KEY (account_id, role_id, scope)
);

-- Append-only audit trail: who, what, when, before/after.
CREATE TABLE audit_events (
    id          bigserial PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor_id    uuid,
    actor_name  text NOT NULL,
    actor_ip    text NOT NULL DEFAULT '',
    user_agent  text NOT NULL DEFAULT '',
    request_id  text NOT NULL DEFAULT '',
    action      text NOT NULL,
    target_type text NOT NULL DEFAULT '',
    target_id   text NOT NULL DEFAULT '',
    target_name text NOT NULL DEFAULT '',
    outcome     text NOT NULL CHECK (outcome IN ('success', 'failure')),
    before      jsonb,
    after       jsonb,
    details     jsonb
);
CREATE INDEX audit_events_occurred_idx ON audit_events (occurred_at DESC, id DESC);
CREATE INDEX audit_events_action_idx ON audit_events (action);
CREATE INDEX audit_events_actor_idx ON audit_events (actor_id);
CREATE INDEX audit_events_target_idx ON audit_events (target_type, target_id);

CREATE FUNCTION audit_events_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events rows are immutable';
END;
$$;
CREATE TRIGGER audit_events_no_update
    BEFORE UPDATE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_immutable();

-- Durable task queue (workers use FOR UPDATE SKIP LOCKED).
CREATE TABLE tasks (
    id           bigserial PRIMARY KEY,
    kind         text NOT NULL,
    payload      jsonb NOT NULL DEFAULT '{}',
    status       text NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'running', 'done', 'failed')),
    attempts     integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 10 CHECK (max_attempts > 0),
    run_at       timestamptz NOT NULL DEFAULT now(),
    locked_at    timestamptz,
    locked_by    text,
    last_error   text,
    -- Deduplicates scheduled or idempotent work while it is queued.
    unique_key   text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz
);
CREATE INDEX tasks_ready_idx ON tasks (run_at, id) WHERE status = 'pending';
CREATE INDEX tasks_running_idx ON tasks (locked_at) WHERE status = 'running';
CREATE UNIQUE INDEX tasks_unique_active_idx ON tasks (unique_key)
    WHERE unique_key IS NOT NULL AND status IN ('pending', 'running');
