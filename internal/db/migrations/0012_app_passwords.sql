-- Application passwords: secondary passwords a directory user gives to an
-- application that cannot do MFA or SSO (IMAP/SMTP clients, scanners,
-- CalDAV, agents). They live in LibreDS only, never in Samba, so they can
-- never open a Windows or Linux session nor obtain a Kerberos ticket.
--
-- Format shown once: lds_app_<id>_<secret>. Only the SHA-256 of the secret
-- is stored: the secret is random (24 base62 characters, ~143 bits), so a
-- fast hash is enough and keeps each IMAP login cheap.
CREATE TABLE app_passwords (
    id                text PRIMARY KEY,
    user_id           uuid NOT NULL,          -- directory objectGUID
    user_login        text NOT NULL,          -- sAMAccountName, for display
    name              text NOT NULL,
    secret_hash       bytea NOT NULL,
    usages            text[] NOT NULL,        -- imap, pop3, smtp, dav
    allowed_networks  text[] NOT NULL DEFAULT '{}',
    expires_at        timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    created_by        text NOT NULL,
    last_used_at      timestamptz,
    last_used_ip      text NOT NULL DEFAULT '',
    last_used_service text NOT NULL DEFAULT ''
);
CREATE INDEX app_passwords_user_idx ON app_passwords (user_id);

-- Servers allowed to ask LibreDS to check a user's credentials (mail
-- servers through the Dovecot helper). Token format: lds_svc_<id>_<secret>.
CREATE TABLE auth_clients (
    id                 text PRIMARY KEY,
    name               text NOT NULL UNIQUE,
    secret_hash        bytea NOT NULL,
    usages             text[] NOT NULL,
    -- Whether the directory (Samba) password is accepted as well. Off by
    -- default: only application passwords are, so a stolen directory
    -- password cannot bypass MFA through IMAP.
    directory_password boolean NOT NULL DEFAULT false,
    created_at         timestamptz NOT NULL DEFAULT now(),
    created_by         text NOT NULL,
    last_used_at       timestamptz,
    last_used_ip       text NOT NULL DEFAULT ''
);
