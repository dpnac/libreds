-- SSH certificate authority: LibreDS signs short user certificates (Mon
-- espace, libreds-cli) and host certificates for the servers its agent
-- manages. Two Ed25519 keys (users, hosts), sealed with the master key.

CREATE TABLE ssh_settings (
    id                  boolean PRIMARY KEY DEFAULT true CHECK (id),
    enabled             boolean NOT NULL DEFAULT false,
    user_validity_hours integer NOT NULL DEFAULT 12 CHECK (user_validity_hours BETWEEN 1 AND 24),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    updated_by          text NOT NULL DEFAULT ''
);
INSERT INTO ssh_settings DEFAULT VALUES;

CREATE TABLE ssh_ca_keys (
    kind       text PRIMARY KEY CHECK (kind IN ('user', 'host')),
    public_key text NOT NULL,   -- authorized_keys format
    private    bytea NOT NULL,  -- sealed Ed25519 seed, additional data: "ssh-ca:" + kind
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Sign-in of libreds-cli (device authorization): the command shows a code,
-- the user approves it in Mon espace, the command fetches the certificate.
CREATE TABLE ssh_device_requests (
    id          text PRIMARY KEY,
    device_hash bytea NOT NULL UNIQUE,  -- SHA-256 of the secret the command polls with
    user_code   text NOT NULL UNIQUE,
    public_key  text NOT NULL,
    client_name text NOT NULL DEFAULT '',
    client_ip   text NOT NULL DEFAULT '',
    status      text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied')),
    login       text NOT NULL DEFAULT '',
    certificate text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);
CREATE INDEX ssh_device_requests_expires ON ssh_device_requests (expires_at);
