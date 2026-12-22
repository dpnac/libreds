-- Updates of the LibreDS packages asked from the console (0.18.0): the
-- console's host through libreds-update.service, a controller's host
-- through its companion. One update at a time.
CREATE TABLE update_runs (
    id             bigserial PRIMARY KEY,
    target         text NOT NULL CHECK (target IN ('console', 'controller')),
    controller_id  uuid REFERENCES domain_controllers (id) ON DELETE SET NULL,
    hostname       text NOT NULL,
    from_version   text NOT NULL DEFAULT '',
    version        text NOT NULL,
    -- backup: waits for the backup made first; pending: asked from the
    -- host; running: the host installs.
    status         text NOT NULL CHECK (status IN ('backup', 'pending', 'running', 'ok', 'failed')),
    backup_run     bigint REFERENCES backup_runs (id) ON DELETE SET NULL,
    backup_skipped boolean NOT NULL DEFAULT false,
    requested_by   text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    sent_at        timestamptz,
    started_at     timestamptz,
    finished_at    timestamptz,
    error          text NOT NULL DEFAULT '',
    output         text NOT NULL DEFAULT '',
    packages       jsonb NOT NULL DEFAULT '{}'
);

CREATE UNIQUE INDEX update_runs_one_open ON update_runs ((true)) WHERE status IN ('backup', 'pending', 'running');

-- The backup made before an update.
ALTER TABLE backup_runs DROP CONSTRAINT backup_runs_trigger_check;
ALTER TABLE backup_runs ADD CONSTRAINT backup_runs_trigger_check CHECK (trigger IN ('schedule', 'manual', 'update'));
