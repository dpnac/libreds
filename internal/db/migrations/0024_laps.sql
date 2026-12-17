-- Local administrator password of each computer (LAPS): the agent sets a
-- random password on the built-in administrator account (Windows) or
-- root (Linux) and reports it; LibreDS keeps it sealed with the master
-- key and asks for a new one when it is too old or after it was shown.

ALTER TABLE device_settings
    ADD COLUMN laps_windows boolean NOT NULL DEFAULT false,
    ADD COLUMN laps_linux boolean NOT NULL DEFAULT false,
    ADD COLUMN laps_max_age_days integer NOT NULL DEFAULT 30
        CHECK (laps_max_age_days BETWEEN 1 AND 365),
    -- Hours after the password was shown before it changes; 0: never.
    ADD COLUMN laps_after_read_hours integer NOT NULL DEFAULT 8
        CHECK (laps_after_read_hours BETWEEN 0 AND 168);

CREATE TABLE device_laps (
    device_id        text PRIMARY KEY REFERENCES devices (id) ON DELETE CASCADE,
    account          text NOT NULL DEFAULT '',
    password         bytea,          -- sealed, additional data: device id
    set_at           timestamptz,
    -- The password before, kept in case the computer is restored from a
    -- backup taken before the last change.
    previous         bytea,
    previous_set_at  timestamptz,
    -- Change asked of the agent (a nonce), empty when none is pending.
    requested        text NOT NULL DEFAULT '',
    requested_at     timestamptz,
    requested_reason text NOT NULL DEFAULT '',
    -- Nonce of the change that gave the stored password (a report sent
    -- again is not stored twice).
    reported         text NOT NULL DEFAULT '',
    revealed_at      timestamptz,
    revealed_by      text NOT NULL DEFAULT '',
    last_error       text NOT NULL DEFAULT '',
    error_at         timestamptz
);
