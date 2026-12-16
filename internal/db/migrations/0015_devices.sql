-- Linux servers joined to the domain by libreds-agent, the tokens that
-- enroll them, and the access rules the agent applies on each server.

-- Enrollment tokens. Format shown once: lds_enr_<id>_<secret>; only the
-- SHA-256 of the secret is stored.
CREATE TABLE device_tokens (
    id          text PRIMARY KEY,
    name        text NOT NULL,
    secret_hash bytea NOT NULL,
    ou          text NOT NULL DEFAULT '',   -- DN; empty: the default Computers container
    expires_at  timestamptz NOT NULL,
    uses_left   integer NOT NULL CHECK (uses_left >= 0),
    used        integer NOT NULL DEFAULT 0,
    created_at  timestamptz NOT NULL DEFAULT now(),
    created_by  text NOT NULL
);

-- Enrolled devices. Their agent authenticates with lds_dev_<id>_<secret>.
CREATE TABLE devices (
    id               text PRIMARY KEY,
    name             text NOT NULL,              -- computer name, lower case
    dns_host_name    text NOT NULL DEFAULT '',
    computer_dn      text NOT NULL DEFAULT '',
    secret_hash      bytea NOT NULL,
    token_id         text,                       -- token used, kept after it is removed
    facts            jsonb NOT NULL DEFAULT '{}',
    enrolled_at      timestamptz NOT NULL DEFAULT now(),
    last_seen_at     timestamptz,
    last_seen_ip     text NOT NULL DEFAULT '',
    applied_revision text NOT NULL DEFAULT '',
    last_error       text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX devices_name_idx ON devices (name);

-- Settings applied on every server.
CREATE TABLE device_settings (
    id          boolean PRIMARY KEY DEFAULT true CHECK (id),
    -- Accounts appear on servers by their name alone (user) rather than
    -- user@domain (SSSD use_fully_qualified_names).
    short_names boolean NOT NULL DEFAULT true,
    updated_at  timestamptz NOT NULL DEFAULT now()
);
INSERT INTO device_settings (id) VALUES (true);

-- Who may open a session on which servers (host-based access control).
-- A server with no rule that applies to it accepts no directory account.
CREATE TABLE hbac_rules (
    id          text PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '',
    groups      text[] NOT NULL,     -- directory group names (sAMAccountName)
    all_hosts   boolean NOT NULL DEFAULT false,
    hosts       text[] NOT NULL DEFAULT '{}',   -- device ids
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Who may run any command as root with sudo on which servers.
CREATE TABLE sudo_rules (
    id          text PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '',
    groups      text[] NOT NULL,
    all_hosts   boolean NOT NULL DEFAULT false,
    hosts       text[] NOT NULL DEFAULT '{}',
    no_password boolean NOT NULL DEFAULT false,
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Domain administrators may log in to every server and use sudo with
-- their password, as on the domain controllers.
INSERT INTO hbac_rules (id, name, description, groups, all_hosts)
VALUES ('domain-admins', 'Administrateurs du domaine', 'Connexion des administrateurs du domaine sur tous les serveurs.', '{Domain Admins}', true);
INSERT INTO sudo_rules (id, name, description, groups, all_hosts)
VALUES ('domain-admins', 'Administrateurs du domaine', 'sudo pour les administrateurs du domaine, avec leur mot de passe.', '{Domain Admins}', true);
