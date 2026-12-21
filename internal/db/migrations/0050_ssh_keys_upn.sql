-- UPN of the account owning SSH keys, lower case: the Linux agents also
-- write the keys under it, since sshd looks them up under the name the
-- client logs in with (login, login@domain or the UPN). Filled when a key
-- is added and kept up to date by the reconciliation.
ALTER TABLE user_ssh_keys ADD COLUMN user_upn text NOT NULL DEFAULT '';
