-- 0.11.1: lifetime and idle timeout of console sessions, set in Settings.
-- NULL: the value of the configuration file (auth.session_ttl,
-- auth.idle_timeout). A session keeps the end it got at sign-in; the idle
-- timeout applies to every session at once.

CREATE TABLE console_session_settings (
    id                   boolean PRIMARY KEY DEFAULT true CHECK (id),
    session_ttl_minutes  integer CHECK (session_ttl_minutes BETWEEN 60 AND 1440),
    idle_timeout_minutes integer CHECK (idle_timeout_minutes BETWEEN 5 AND 480),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    updated_by           text NOT NULL DEFAULT ''
);
INSERT INTO console_session_settings DEFAULT VALUES;
