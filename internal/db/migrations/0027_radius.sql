-- RADIUS / 802.1X: FreeRADIUS on the domain controllers, configured by
-- libreds-dc. Clients (access points, switches, VPN) with a shared secret
-- sealed with the master key; rules give access by group, with a VLAN.

CREATE TABLE radius_settings (
    id         boolean PRIMARY KEY DEFAULT true CHECK (id),
    enabled    boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by text NOT NULL DEFAULT ''
);
INSERT INTO radius_settings DEFAULT VALUES;

CREATE TABLE radius_clients (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL UNIQUE,
    address     text NOT NULL,          -- IP address or network (CIDR)
    secret      bytea NOT NULL,         -- sealed, additional data: "radius-client:" + id
    secret_hint text NOT NULL DEFAULT '',
    description text NOT NULL DEFAULT '',
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now(),
    created_by  text NOT NULL DEFAULT '',
    updated_at  timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz
);

-- Rules are evaluated in position order; the first one matching the client
-- and a group of the user gives access (and its VLAN).
CREATE TABLE radius_rules (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL,
    position    integer NOT NULL,
    groups      text[] NOT NULL,        -- group names (sAMAccountName)
    clients     uuid[] NOT NULL DEFAULT '{}', -- empty: every client
    vlan        text NOT NULL DEFAULT '',     -- empty: no VLAN attribute
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Authentications reported by the controllers (kept 90 days).
CREATE TABLE radius_events (
    id            bigserial PRIMARY KEY,
    at            timestamptz NOT NULL,
    controller_id uuid,
    controller    text NOT NULL DEFAULT '',
    client_id     uuid,
    client        text NOT NULL DEFAULT '',
    username      text NOT NULL DEFAULT '',
    mac           text NOT NULL DEFAULT '',
    method        text NOT NULL DEFAULT '',  -- peap, pap
    result        text NOT NULL CHECK (result IN ('accept', 'reject')),
    reason        text NOT NULL DEFAULT '',
    rule          text NOT NULL DEFAULT '',
    vlan          text NOT NULL DEFAULT ''
);
CREATE INDEX radius_events_at ON radius_events (at DESC);
CREATE INDEX radius_events_user ON radius_events (lower(username), at DESC);

-- State of FreeRADIUS on each controller (reported by libreds-dc).
CREATE TABLE radius_controllers (
    controller_id uuid PRIMARY KEY REFERENCES domain_controllers (id) ON DELETE CASCADE,
    installed     boolean NOT NULL DEFAULT false,
    running       boolean NOT NULL DEFAULT false,
    version       text NOT NULL DEFAULT '',
    revision      text NOT NULL DEFAULT '',
    error         text NOT NULL DEFAULT '',
    cert_not_after timestamptz,
    cert_sha256   text NOT NULL DEFAULT '',
    reported_at   timestamptz NOT NULL DEFAULT now()
);
