-- Public endpoints: host names the console serves with a certificate from
-- an ACME authority (Let's Encrypt), validated over DNS-01 through the API
-- of the DNS provider hosting each name's zone. The primary issues and
-- renews them, then the companions install them for the consoles of the
-- other controllers.

-- ACME account (single row). The account key is sealed with the instance
-- master key.
CREATE TABLE acme_settings (
    id          boolean PRIMARY KEY DEFAULT true CHECK (id),
    email       text NOT NULL DEFAULT '',
    staging     boolean NOT NULL DEFAULT false,
    account_key bytea,
    -- Bumped whenever the set of certificates changes: controllers whose
    -- tls_generation is lower get them again.
    generation  bigint NOT NULL DEFAULT 0,
    updated_at  timestamptz NOT NULL DEFAULT now()
);
INSERT INTO acme_settings DEFAULT VALUES;

-- DNS providers publishing the challenge records. A name's challenge goes
-- to the provider holding the longest zone that contains it.
CREATE TABLE dns_providers (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL UNIQUE,
    kind       text NOT NULL,
    -- Settings that are not secret (API URL, server…).
    config     jsonb NOT NULL DEFAULT '{}',
    -- Sealed JSON object of the secret settings (keys, tokens).
    secrets    bytea,
    -- Zones served by this provider; empty: the zones its API lists.
    zones      text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE endpoints (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    hostname   text NOT NULL UNIQUE,
    service    text NOT NULL,
    -- pending (never issued), issuing, valid, failed (last attempt).
    status     text NOT NULL DEFAULT 'pending',
    last_error text NOT NULL DEFAULT '',
    cert_pem   text NOT NULL DEFAULT '',
    key_pem    bytea,
    staging    boolean NOT NULL DEFAULT false,
    issued_at  timestamptz,
    not_after  timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE domain_controllers ADD COLUMN tls_generation bigint NOT NULL DEFAULT 0;
