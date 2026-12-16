-- Endpoints may also be served with a certificate of the internal CA
-- (internal names, trusted by the enrolled computers) or a self-signed
-- one (tests), besides an ACME authority (Let's Encrypt).
ALTER TABLE endpoints ADD COLUMN issuer text NOT NULL DEFAULT 'acme'
    CHECK (issuer IN ('acme', 'internal', 'self'));
