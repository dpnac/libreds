-- Second-factor guessing (0.7.3): wrong codes are counted per account apart
-- from wrong passwords, so that a right password no longer clears them; a
-- right code does. Every max_failures wrong codes lock the account, for twice
-- as long each time (up to a day).
ALTER TABLE accounts ADD COLUMN mfa_failures integer NOT NULL DEFAULT 0;

-- The same for the second factor of the single sign-on.
ALTER TABLE user_mfa
    ADD COLUMN failures     integer NOT NULL DEFAULT 0,
    ADD COLUMN locked_until timestamptz;
