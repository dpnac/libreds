-- Global administrators of the console are mirrored by a directory account
-- (member of Domain Admins) with the same password, synchronised when the
-- console sees it in clear: at sign-in and password change.

ALTER TABLE accounts
    -- objectGUID of the directory account, empty when not linked yet.
    ADD COLUMN directory_guid        text NOT NULL DEFAULT '',
    -- password_hash at the last synchronisation: a difference means the
    -- directory password is stale.
    ADD COLUMN directory_synced_hash text NOT NULL DEFAULT '',
    -- Password sealed with the master key while the directory is not
    -- installed yet; erased once the account is linked.
    ADD COLUMN directory_pending     bytea;
