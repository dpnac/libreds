-- Smart cards (PIV keys): logon to Windows and Linux with a key pair made
-- on the card. LibreDS has its own certificate authority for them (RSA,
-- sealed with the master key), distinct from the console's TLS CA: only it
-- is published in the domain's NTAuth store and trusted by the KDCs.

CREATE TABLE smartcard_settings (
    id              boolean PRIMARY KEY DEFAULT true CHECK (id),
    enabled         boolean NOT NULL DEFAULT false,
    validity_days   integer NOT NULL DEFAULT 365 CHECK (validity_days BETWEEN 30 AND 1095),
    -- Users may enroll their own key from Mon espace.
    self_enroll     boolean NOT NULL DEFAULT true,
    -- The CA: certificate (DER) and sealed PKCS #8 key, additional data
    -- "smartcard-ca". Made at the first activation, kept afterwards.
    ca_certificate  bytea,
    ca_key          bytea,
    -- The current certificate revocation list (DER) and its number.
    crl             bytea,
    crl_number      bigint NOT NULL DEFAULT 0,
    crl_updated_at  timestamptz,
    crl_dirty       boolean NOT NULL DEFAULT true,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    updated_by      text NOT NULL DEFAULT ''
);
INSERT INTO smartcard_settings DEFAULT VALUES;

-- A card given to a user. pending: enrollment started; active: the
-- certificate is on the card; suspended: on hold in the CRL (can be
-- resumed); revoked: for good.
CREATE TABLE smartcards (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         text NOT NULL,           -- objectGUID of the account
    login           text NOT NULL,
    upn             text NOT NULL,
    status          text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'suspended', 'revoked')),
    card_serial     text NOT NULL DEFAULT '',
    card_model      text NOT NULL DEFAULT '',
    card_version    text NOT NULL DEFAULT '',
    cert_serial     text NOT NULL DEFAULT '', -- hexadecimal
    certificate     bytea,                     -- DER
    not_before      timestamptz,
    not_after       timestamptz,
    -- PUK and PIV management key set at enrollment, sealed (additional
    -- data "smartcard-puk:" / "smartcard-mgmt:" + id), never shown.
    puk             bytea,
    management_key  bytea,
    reason          text NOT NULL DEFAULT '',  -- of the suspension or revocation
    enrolled_by     text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX smartcards_user ON smartcards (user_id);
CREATE UNIQUE INDEX smartcards_cert_serial ON smartcards (cert_serial) WHERE cert_serial <> '';

-- Entries of the CRL: kept until the certificate expires. hold: suspended
-- (removed when the card is resumed).
CREATE TABLE smartcard_revoked (
    serial      text PRIMARY KEY,               -- hexadecimal
    card_id     uuid,
    reason      text NOT NULL,
    hold        boolean NOT NULL DEFAULT false,
    revoked_at  timestamptz NOT NULL DEFAULT now(),
    not_after   timestamptz NOT NULL
);

-- One-time enrollment codes, made in the console (for a user) or in Mon
-- espace (for oneself), typed in libreds-cli. Only hashes are kept.
CREATE TABLE smartcard_enrollments (
    id           text PRIMARY KEY,
    code_hash    bytea NOT NULL UNIQUE,          -- SHA-256 of the code
    secret_hash  bytea UNIQUE,                   -- SHA-256 of the session secret given to libreds-cli
    user_id      text NOT NULL,
    login        text NOT NULL,
    card_id      uuid,                           -- renewal of this card, then the card made
    status       text NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'started', 'issued', 'done')),
    created_by   text NOT NULL DEFAULT '',
    self         boolean NOT NULL DEFAULT false,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);
CREATE INDEX smartcard_enrollments_expires ON smartcard_enrollments (expires_at);

-- KDC certificates of the controllers (PKINIT), renewed by the companion.
CREATE TABLE smartcard_kdc (
    controller_id uuid PRIMARY KEY REFERENCES domain_controllers (id) ON DELETE CASCADE,
    hostname      text NOT NULL,
    cert_serial   text NOT NULL,
    certificate   bytea NOT NULL,
    not_after     timestamptz NOT NULL,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    -- What the companion last reported.
    revision      text NOT NULL DEFAULT '',
    error         text NOT NULL DEFAULT '',
    reported_at   timestamptz
);
