-- Automatic membership (0.13.0): a rule on the accounts' attributes and
-- OU decides the members of a directory group. LibreDS adds the accounts
-- that match and removes the others; members are not changed by hand.

CREATE TABLE auto_groups (
    -- objectGUID of the managed group (lower case).
    group_guid   text PRIMARY KEY,
    -- Last known name, for the audit and a group that disappeared.
    group_name   text NOT NULL,
    description  text NOT NULL DEFAULT '',
    -- Disabled: members kept as they are and editable by hand.
    enabled      boolean NOT NULL DEFAULT true,
    -- all: every condition must hold; any: one is enough.
    match        text NOT NULL DEFAULT 'all' CHECK (match IN ('all', 'any')),
    -- [{"attribute": …, "operator": …, "values": […]}]
    conditions   jsonb NOT NULL,
    last_run_at  timestamptz,
    last_added   integer NOT NULL DEFAULT 0,
    last_removed integer NOT NULL DEFAULT 0,
    last_error   text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
