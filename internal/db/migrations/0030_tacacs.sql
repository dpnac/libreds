-- TACACS+: device administration (switches, routers, firewalls) served by
-- libreds-dc on the domain controllers (TCP 49). Devices with a shared
-- secret sealed with the master key; rules give a privilege level and the
-- commands allowed by group.

CREATE TABLE tacacs_settings (
    id         boolean PRIMARY KEY DEFAULT true CHECK (id),
    enabled    boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by text NOT NULL DEFAULT ''
);
INSERT INTO tacacs_settings DEFAULT VALUES;

CREATE TABLE tacacs_devices (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL UNIQUE,
    address     text NOT NULL,          -- IP address or network (CIDR), IPv4 or IPv6
    secret      bytea NOT NULL,         -- sealed, additional data: "tacacs-device:" + id
    secret_hint text NOT NULL DEFAULT '',
    description text NOT NULL DEFAULT '',
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now(),
    created_by  text NOT NULL DEFAULT '',
    updated_at  timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz
);

-- Rules are evaluated in position order; the first one matching the device
-- and a group of the user applies: its privilege level and commands.
CREATE TABLE tacacs_rules (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL,
    position    integer NOT NULL,
    groups      text[] NOT NULL,              -- group names (sAMAccountName)
    devices     uuid[] NOT NULL DEFAULT '{}', -- empty: every device
    privilege   integer NOT NULL DEFAULT 15 CHECK (privilege BETWEEN 0 AND 15),
    allow_commands text[] NOT NULL DEFAULT '{}', -- empty: every command not denied
    deny_commands  text[] NOT NULL DEFAULT '{}',
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Sign-ins, command authorizations and accounting records reported by the
-- controllers (kept 90 days).
CREATE TABLE tacacs_events (
    id            bigserial PRIMARY KEY,
    at            timestamptz NOT NULL,
    controller_id uuid,
    controller    text NOT NULL DEFAULT '',
    device_id     uuid,
    device        text NOT NULL DEFAULT '',
    username      text NOT NULL DEFAULT '',
    remote        text NOT NULL DEFAULT '',  -- where the administrator connects from (rem_addr)
    kind          text NOT NULL CHECK (kind IN ('login', 'command', 'accounting')),
    result        text NOT NULL CHECK (result IN ('accept', 'reject', 'start', 'stop', 'update')),
    reason        text NOT NULL DEFAULT '',
    rule          text NOT NULL DEFAULT '',
    privilege     integer NOT NULL DEFAULT 0,
    command       text NOT NULL DEFAULT ''
);
CREATE INDEX tacacs_events_at ON tacacs_events (at DESC);
CREATE INDEX tacacs_events_user ON tacacs_events (lower(username), at DESC);

-- State of the TACACS+ server on each controller (reported by libreds-dc).
CREATE TABLE tacacs_controllers (
    controller_id uuid PRIMARY KEY REFERENCES domain_controllers (id) ON DELETE CASCADE,
    running       boolean NOT NULL DEFAULT false,
    revision      text NOT NULL DEFAULT '',
    error         text NOT NULL DEFAULT '',
    reported_at   timestamptz NOT NULL DEFAULT now()
);
