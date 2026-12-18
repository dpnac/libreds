-- Console sign-in throttling (0.7.6): wrong passwords no longer lock the
-- account for everyone. They are counted per account (the name typed,
-- known or not) and source address (IPv6: /64): a growing delay between
-- attempts, then the source is blocked for this account. A wide cap over
-- all sources (source '*') stops a guessing spread over many addresses.

CREATE TABLE login_throttle (
    username        text NOT NULL,
    source          text NOT NULL,      -- address, IPv6 /64, or '*' (all sources)
    failures        integer NOT NULL DEFAULT 0,
    last_failure_at timestamptz NOT NULL DEFAULT now(),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    blocked_until   timestamptz,
    PRIMARY KEY (username, source)
);
CREATE INDEX login_throttle_last_failure ON login_throttle (last_failure_at);

-- Wrong passwords of the last hour, all sources, for the wide cap.
CREATE TABLE login_failures (
    username text NOT NULL,
    at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX login_failures_username_at ON login_failures (username, at);
CREATE INDEX login_failures_at ON login_failures (at);

-- The former per-account lockout of wrong passwords ends; the one of
-- wrong second factor codes (mfa_failures) stays.
UPDATE accounts SET failed_logins = 0, locked_until = NULL WHERE mfa_failures = 0;
