-- 0.10.0: backups. An archive holds the LibreDS database (Hydra's schema
-- included), the configuration and state directories (master key,
-- internal CA) and, from one controller's companion, an offline backup of
-- the directory (samba-tool domain backup offline). It is encrypted with
-- age to the public keys set here: the server cannot read its own
-- archives. A local copy is kept on the primary and every enabled
-- destination receives one.

CREATE TABLE backup_settings (
    id                boolean PRIMARY KEY DEFAULT true CHECK (id),
    enabled           boolean NOT NULL DEFAULT false,
    -- Daily run, in the server's local time.
    schedule_time     text NOT NULL DEFAULT '02:30' CHECK (schedule_time ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
    keep_daily        integer NOT NULL DEFAULT 14 CHECK (keep_daily BETWEEN 1 AND 366),
    keep_monthly      integer NOT NULL DEFAULT 6 CHECK (keep_monthly BETWEEN 0 AND 120),
    keep_local        integer NOT NULL DEFAULT 3 CHECK (keep_local BETWEEN 1 AND 60),
    -- age recipients (age1...): public keys, not secrets.
    recipients        text[] NOT NULL DEFAULT '{}',
    include_directory boolean NOT NULL DEFAULT true,
    updated_at        timestamptz NOT NULL DEFAULT now(),
    updated_by        text NOT NULL DEFAULT ''
);
INSERT INTO backup_settings DEFAULT VALUES;

CREATE TABLE backup_destinations (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL UNIQUE,
    kind       text NOT NULL CHECK (kind IN ('folder', 'sftp', 's3', 'smb', 'webdav')),
    -- Non-secret settings (host, path, bucket, user...).
    config     jsonb NOT NULL DEFAULT '{}',
    -- Password, secret key or SSH private key, sealed with the master key
    -- (additional data "backup-destination:<id>").
    secret     bytea,
    enabled    boolean NOT NULL DEFAULT true,
    status     text NOT NULL DEFAULT 'unverified' CHECK (status IN ('unverified', 'ok', 'failed')),
    last_error text NOT NULL DEFAULT '',
    checked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Controllers whose companion can make the directory's backup.
CREATE TABLE backup_controllers (
    controller_id uuid PRIMARY KEY REFERENCES domain_controllers (id) ON DELETE CASCADE,
    hostname      text NOT NULL,
    seen_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE backup_runs (
    id                bigserial PRIMARY KEY,
    trigger           text NOT NULL CHECK (trigger IN ('schedule', 'manual')),
    requested_by      text NOT NULL DEFAULT '',
    status            text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'ok', 'partial', 'failed')),
    step              text NOT NULL DEFAULT '',
    created_at        timestamptz NOT NULL DEFAULT now(),
    started_at        timestamptz,
    finished_at       timestamptz,
    file_name         text NOT NULL DEFAULT '',
    size              bigint NOT NULL DEFAULT 0,
    sha256            text NOT NULL DEFAULT '',
    -- What the archive holds and what was checked before encryption.
    contents          jsonb NOT NULL DEFAULT '{}',
    checks            jsonb NOT NULL DEFAULT '[]',
    -- Copy to each destination: [{id, name, status, error}].
    destinations      jsonb NOT NULL DEFAULT '[]',
    error             text NOT NULL DEFAULT '',
    warnings          text[] NOT NULL DEFAULT '{}',
    local_present     boolean NOT NULL DEFAULT false,
    -- Directory backup asked to a companion, sent in chunks.
    dir_controller    uuid REFERENCES domain_controllers (id) ON DELETE SET NULL,
    dir_hostname      text NOT NULL DEFAULT '',
    dir_state         text NOT NULL DEFAULT '' CHECK (dir_state IN ('', 'requested', 'uploading', 'received', 'failed', 'skipped')),
    dir_error         text NOT NULL DEFAULT '',
    dir_size          bigint NOT NULL DEFAULT 0,
    -- Set by "libreds backup verify --restore-test" on this server.
    restore_tested_at timestamptz,
    restore_tested_by text NOT NULL DEFAULT ''
);
CREATE INDEX backup_runs_created ON backup_runs (created_at DESC);
