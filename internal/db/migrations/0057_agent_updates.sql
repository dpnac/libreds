-- Self-update of libreds-agent from the console (0.23.0): the agent
-- installs the console's version when the console asks, by waves (pilot
-- computers, then all), within an optional time window.
CREATE TABLE agent_update_settings (
    id           boolean PRIMARY KEY DEFAULT true CHECK (id),
    -- off: never asked; pilot: the pilot computers only; all: every one.
    mode         text NOT NULL DEFAULT 'off' CHECK (mode IN ('off', 'pilot', 'all')),
    windows      boolean NOT NULL DEFAULT true,
    linux        boolean NOT NULL DEFAULT true,
    -- Hours of the console's time zone; both NULL: at any time. The
    -- window may span midnight (22 to 6).
    window_start smallint CHECK (window_start BETWEEN 0 AND 23),
    window_end   smallint CHECK (window_end BETWEEN 0 AND 23),
    max_parallel integer NOT NULL DEFAULT 20 CHECK (max_parallel BETWEEN 1 AND 1000),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CHECK ((window_start IS NULL) = (window_end IS NULL)),
    CHECK (window_start IS NULL OR window_start <> window_end)
);
INSERT INTO agent_update_settings (id) VALUES (true);

-- Where each computer's update stands: sent (asked, not started yet),
-- running (the installer runs), ok, failed (retried after a delay, at
-- most three times before an administrator asks again).
ALTER TABLE devices
    ADD COLUMN update_pilot    boolean NOT NULL DEFAULT false,
    ADD COLUMN update_id       text NOT NULL DEFAULT '',
    ADD COLUMN update_state    text NOT NULL DEFAULT '' CHECK (update_state IN ('', 'sent', 'running', 'ok', 'failed')),
    ADD COLUMN update_version  text NOT NULL DEFAULT '',
    ADD COLUMN update_from     text NOT NULL DEFAULT '',
    ADD COLUMN update_error    text NOT NULL DEFAULT '',
    ADD COLUMN update_output   text NOT NULL DEFAULT '',
    ADD COLUMN update_at       timestamptz,
    ADD COLUMN update_failures integer NOT NULL DEFAULT 0;
