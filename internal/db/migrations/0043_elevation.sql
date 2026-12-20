-- Temporary elevation (0.11.0): members of eligible groups ask for sudo
-- (Linux) or local administrator rights (Windows) on some servers for a
-- few hours; an approver accepts or refuses; the agents apply the grant
-- until it ends.

CREATE TABLE elevation_rules (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL,
    description text NOT NULL DEFAULT '',
    -- Directory groups whose members (nested included) may ask.
    groups      text[] NOT NULL,
    all_hosts   boolean NOT NULL DEFAULT false,
    hosts       text[] NOT NULL DEFAULT '{}', -- device ids
    -- Linux: sudo does not ask for the password.
    no_password boolean NOT NULL DEFAULT false,
    max_hours   integer NOT NULL DEFAULT 4 CHECK (max_hours BETWEEN 1 AND 8),
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX elevation_rules_name_key ON elevation_rules (lower(name));

CREATE TABLE elevation_requests (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    -- The rule, and what it gave when the request was made: an approval
    -- grants what was asked for, whatever the rule becomes.
    rule_id       uuid REFERENCES elevation_rules (id) ON DELETE SET NULL,
    rule_name     text NOT NULL,
    all_hosts     boolean NOT NULL,
    hosts         text[] NOT NULL DEFAULT '{}',
    no_password   boolean NOT NULL,
    -- The directory account (objectGUID, lower case).
    user_id       text NOT NULL,
    user_login    text NOT NULL,
    user_name     text NOT NULL DEFAULT '',
    reason        text NOT NULL,
    hours         integer NOT NULL CHECK (hours BETWEEN 1 AND 8),
    status        text NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending', 'active', 'denied', 'expired', 'revoked', 'cancelled')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    decided_by    text NOT NULL DEFAULT '',
    decided_at    timestamptz,
    note          text NOT NULL DEFAULT '',
    -- Set at approval: decided_at + hours.
    expires_at    timestamptz,
    ended_at      timestamptz,
    ended_by      text NOT NULL DEFAULT ''
);

-- One open request per account and rule.
CREATE UNIQUE INDEX elevation_requests_open ON elevation_requests (rule_id, user_id)
    WHERE status IN ('pending', 'active');
CREATE INDEX elevation_requests_status ON elevation_requests (status, expires_at);
CREATE INDEX elevation_requests_user ON elevation_requests (user_id, created_at DESC);
CREATE INDEX elevation_requests_created ON elevation_requests (created_at DESC);
