-- Which groups an application receives in the "groups" claim:
--   requested  every group of the user, when the application asks for
--              the "groups" scope (default, as before);
--   always     every group, even when the application does not ask;
--   allowed    always, but only the application's allowed groups (the
--              ones the user is a member of, nested groups included).
ALTER TABLE sso_clients
    ADD COLUMN groups_claim text NOT NULL DEFAULT 'requested'
        CHECK (groups_claim IN ('requested', 'always', 'allowed'));
