-- SAML 2.0 applications. LibreDS is the identity provider: a SAML
-- application is an sso_clients row of kind 'saml' (name, groups allowed
-- to sign in, groups sent, assertion consumer service URLs in
-- redirect_uris) with its SAML settings here.
ALTER TABLE sso_clients DROP CONSTRAINT sso_clients_kind_check;
ALTER TABLE sso_clients ADD CONSTRAINT sso_clients_kind_check CHECK (kind IN ('web', 'spa', 'service', 'saml'));

CREATE TABLE saml_clients (
    client_id       text PRIMARY KEY REFERENCES sso_clients (id) ON DELETE CASCADE,
    entity_id       text NOT NULL,
    -- SingleLogoutService of the application (HTTP-Redirect or HTTP-POST);
    -- empty: no single logout.
    slo_url         text NOT NULL DEFAULT '',
    slo_binding     text NOT NULL DEFAULT 'redirect' CHECK (slo_binding IN ('redirect', 'post')),
    -- PEM certificate of the application: checks its signed requests and
    -- logout messages, and encrypts the assertions when asked.
    certificate     text NOT NULL DEFAULT '',
    -- NameID sent: e-mail address, objectGUID (persistent), login or UPN.
    name_id         text NOT NULL DEFAULT 'email' CHECK (name_id IN ('email', 'persistent', 'login', 'upn')),
    -- Names of the attributes: basic (mail, givenName…), oid (urn:oid:…)
    -- or claims (http://schemas.xmlsoap.org/ws/2005/05/identity/claims/…).
    attributes      text NOT NULL DEFAULT 'basic' CHECK (attributes IN ('basic', 'oid', 'claims')),
    -- What is signed: the response and the assertion, or one of them.
    signing         text NOT NULL DEFAULT 'both' CHECK (signing IN ('both', 'assertion', 'response')),
    encrypt         boolean NOT NULL DEFAULT false,
    signed_requests boolean NOT NULL DEFAULT false
);
CREATE UNIQUE INDEX saml_clients_entity_idx ON saml_clients (entity_id);

-- The signing key of the identity provider (RSA, sealed with the master
-- key) and its self-signed certificate, published in the metadata.
CREATE TABLE saml_idp (
    id          boolean PRIMARY KEY DEFAULT true CHECK (id),
    key_sealed  bytea NOT NULL,
    certificate text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Authentication requests waiting for the user to sign in, and the
-- responses ready for the browser (kept until it fetches them).
CREATE TABLE saml_requests (
    id          text PRIMARY KEY,
    client_id   text NOT NULL REFERENCES sso_clients (id) ON DELETE CASCADE,
    -- The AuthnRequest as received (empty: IdP-initiated).
    request     bytea NOT NULL DEFAULT '',
    relay_state text NOT NULL DEFAULT '',
    acs_url     text NOT NULL,
    force_authn boolean NOT NULL DEFAULT false,
    passive     boolean NOT NULL DEFAULT false,
    -- Set once the response is made: the session it is for and the form
    -- the browser posts to the application.
    session_id  text,
    response    text,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);
CREATE INDEX saml_requests_expires_idx ON saml_requests (expires_at);

-- The applications each session signed in to, for single logout.
CREATE TABLE saml_participants (
    session_id     text NOT NULL REFERENCES user_sessions (id) ON DELETE CASCADE,
    client_id      text NOT NULL,
    entity_id      text NOT NULL,
    name_id        text NOT NULL,
    name_id_format text NOT NULL,
    session_index  text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (session_id, entity_id)
);
CREATE INDEX saml_participants_lookup_idx ON saml_participants (entity_id, name_id);

-- Logouts to send to the applications of a session that has ended (the
-- browser goes through them one at a time). Only the SHA-256 of the
-- token is kept.
CREATE TABLE saml_logouts (
    token_hash   bytea PRIMARY KEY,
    participants jsonb NOT NULL,
    return_url   text NOT NULL,
    expires_at   timestamptz NOT NULL
);
