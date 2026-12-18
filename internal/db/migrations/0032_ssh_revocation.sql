-- SSH certificate authority (0.7.6): the extensions of user certificates
-- are settings, and the certificates issued are kept until they expire so
-- that those of a disabled, deleted or reset account can be revoked. The
-- servers receive the revoked serials (sshd RevokedKeys, a KRL).

ALTER TABLE ssh_settings
    ADD COLUMN permit_pty              boolean NOT NULL DEFAULT true,
    ADD COLUMN permit_agent_forwarding boolean NOT NULL DEFAULT true,
    ADD COLUMN permit_port_forwarding  boolean NOT NULL DEFAULT true,
    ADD COLUMN permit_x11_forwarding   boolean NOT NULL DEFAULT false,
    ADD COLUMN permit_user_rc          boolean NOT NULL DEFAULT false;

CREATE TABLE ssh_user_certs (
    serial        text PRIMARY KEY,        -- uint64, decimal
    user_id       text NOT NULL,           -- directory GUID
    login         text NOT NULL,
    fingerprint   text NOT NULL,           -- of the certified key
    source        text NOT NULL DEFAULT '',
    valid_before  timestamptz NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    revoked_at    timestamptz,
    revoke_reason text NOT NULL DEFAULT ''
);
CREATE INDEX ssh_user_certs_user ON ssh_user_certs (user_id);
CREATE INDEX ssh_user_certs_valid ON ssh_user_certs (valid_before);
