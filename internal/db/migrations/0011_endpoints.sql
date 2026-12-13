-- Public endpoints: host names the console serves with a certificate from
-- an ACME authority (Let's Encrypt), validated over DNS-01 through the DNS
-- provider's API. The primary issues and renews them, then the companions
-- install them for the consoles of the other controllers.

-- ACME account and DNS provider (single row). Secrets are sealed with the
-- instance master key.
CREATE TABLE acme_settings (
    id            boolean PRIMARY KEY DEFAULT true CHECK (id),
    email         text NOT NULL DEFAULT '',
    staging       boolean NOT NULL DEFAULT false,
    dns_provider  text NOT NULL DEFAULT 'powerdns',
    dns_api_url   text NOT NULL DEFAULT '',
    dns_server_id text NOT NULL DEFAULT 'localhost',
    dns_api_key   bytea,
    account_key   bytea,
    -- Bumped whenever the set of certificates changes: controllers whose
    -- tls_generation is lower get them again.
    generation    bigint NOT NULL DEFAULT 0,
    updated_at    timestamptz NOT NULL DEFAULT now()
);
INSERT INTO acme_settings DEFAULT VALUES;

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
