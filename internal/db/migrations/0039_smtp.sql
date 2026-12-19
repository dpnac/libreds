-- 0.9.1: outgoing e-mail. The SMTP server LibreDS sends through (test
-- e-mails now; password resets and alerts later). The password is sealed
-- with the master key (additional data "smtp-password"), never returned.

CREATE TABLE smtp_settings (
    id           boolean PRIMARY KEY DEFAULT true CHECK (id),
    host         text NOT NULL DEFAULT '',
    port         integer NOT NULL DEFAULT 587 CHECK (port BETWEEN 1 AND 65535),
    security     text NOT NULL DEFAULT 'starttls' CHECK (security IN ('starttls', 'tls', 'none')),
    username     text NOT NULL DEFAULT '',
    password     bytea,
    from_address text NOT NULL DEFAULT '',
    from_name    text NOT NULL DEFAULT '',
    -- Result of the last send (test or not): unverified after a change.
    status       text NOT NULL DEFAULT 'unverified' CHECK (status IN ('unverified', 'ok', 'failed')),
    last_error   text NOT NULL DEFAULT '',
    checked_at   timestamptz,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    updated_by   text NOT NULL DEFAULT ''
);
INSERT INTO smtp_settings DEFAULT VALUES;
