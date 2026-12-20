-- 0.11.4: shared mailboxes. A shared mailbox is a disabled directory
-- account in one OU (created on first use); who may open it or send as
-- it is kept here, by user or group, and read by the mail server
-- (libreds mail-sync) with its auth client token.

CREATE TABLE shared_mailbox_settings (
    id         boolean PRIMARY KEY DEFAULT true CHECK (id),
    ou_guid    text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by text NOT NULL DEFAULT ''
);
INSERT INTO shared_mailbox_settings DEFAULT VALUES;

CREATE TABLE shared_mailbox_access (
    mailbox_guid   text NOT NULL,
    principal_guid text NOT NULL,
    principal_kind text NOT NULL CHECK (principal_kind IN ('user', 'group')),
    access         text NOT NULL CHECK (access IN ('none', 'read', 'full')),
    send_as        boolean NOT NULL DEFAULT false,
    created_at     timestamptz NOT NULL DEFAULT now(),
    created_by     text NOT NULL DEFAULT '',
    PRIMARY KEY (mailbox_guid, principal_guid),
    CHECK (access <> 'none' OR send_as)
);
CREATE INDEX shared_mailbox_access_principal ON shared_mailbox_access (principal_guid);
