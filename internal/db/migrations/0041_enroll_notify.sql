-- 0.10.1: an e-mail when a computer enrolled with a token is ready (its
-- agent applied the policy: joined, rules in place), or once when it
-- reports an error first. The address is copied to the device at
-- enrollment: the token may be deleted meanwhile.

ALTER TABLE device_tokens ADD COLUMN notify_email text NOT NULL DEFAULT '';

ALTER TABLE devices
    ADD COLUMN notify_email text NOT NULL DEFAULT '',
    -- '': nothing sent yet; error: the error was reported; done: the
    -- computer was reported ready (nothing more is sent).
    ADD COLUMN notify_state text NOT NULL DEFAULT '' CHECK (notify_state IN ('', 'error', 'done'));
