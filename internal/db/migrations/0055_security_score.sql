-- Security score (0.21.0): checks of the configuration and of the accounts,
-- computed on demand. A daily snapshot keeps the trend; an administrator
-- may record that a failing check is handled otherwise (it then counts as
-- passed) or that its risk is accepted (no points, out of the list of
-- actions).

CREATE TABLE security_score_resolutions (
    check_id   text PRIMARY KEY,
    kind       text NOT NULL CHECK (kind IN ('alternate', 'accepted')),
    reason     text NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);

-- One snapshot a day (server date), the last 400 kept.
CREATE TABLE security_score_history (
    day         date PRIMARY KEY,
    score       integer NOT NULL CHECK (score BETWEEN 0 AND 100),
    points      numeric(7, 1) NOT NULL,
    max_points  integer NOT NULL,
    -- Points of each check: {"user_mfa": 7.5, …}.
    checks      jsonb NOT NULL DEFAULT '{}',
    computed_at timestamptz NOT NULL DEFAULT now()
);
