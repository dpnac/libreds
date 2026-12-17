-- Password of root on the domain controllers' hosts (LAPS), changed by the
-- libreds-dc companion: same columns as device_laps, plus whether the
-- companion can change it (0.5.2 and later).

ALTER TABLE device_settings
    ADD COLUMN laps_controllers boolean NOT NULL DEFAULT false;

CREATE TABLE controller_laps (
    controller_id    uuid PRIMARY KEY REFERENCES domain_controllers (id) ON DELETE CASCADE,
    supported        boolean NOT NULL DEFAULT false,
    account          text NOT NULL DEFAULT '',
    password         bytea,          -- sealed, additional data: "laps:dc:" + controller id
    set_at           timestamptz,
    previous         bytea,
    previous_set_at  timestamptz,
    requested        text NOT NULL DEFAULT '',
    requested_at     timestamptz,
    requested_reason text NOT NULL DEFAULT '',
    reported         text NOT NULL DEFAULT '',
    revealed_at      timestamptz,
    revealed_by      text NOT NULL DEFAULT '',
    last_error       text NOT NULL DEFAULT '',
    error_at         timestamptz
);
