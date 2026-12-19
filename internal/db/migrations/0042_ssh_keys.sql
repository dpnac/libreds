-- SSH public keys of directory accounts (the AD schema has no
-- sshPublicKey): the Linux agents write them where sshd reads them
-- (AuthorizedKeysFile), so that a person or an automated client (a
-- service account) logs in with a key. Access stays decided by HBAC.
CREATE TABLE user_ssh_keys (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    -- objectGUID and login of the account.
    user_id     uuid NOT NULL,
    user_login  text NOT NULL,
    -- "type base64", without options nor comment.
    public_key  text NOT NULL,
    key_type    text NOT NULL,
    bits        integer NOT NULL DEFAULT 0,
    -- SHA256:… as ssh-keygen -l prints it.
    fingerprint text NOT NULL,
    comment     text NOT NULL DEFAULT '',
    -- Addresses, networks or host patterns the key is accepted from
    -- (authorized_keys option from=); empty: anywhere.
    from_hosts  text[] NOT NULL DEFAULT '{}',
    -- Suspended while the account is disabled; not sent to the servers.
    suspended   boolean NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now(),
    created_by  text NOT NULL DEFAULT '',
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, fingerprint)
);
