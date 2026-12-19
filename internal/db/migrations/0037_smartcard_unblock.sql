-- 0.8.5: self-service PIN unblock of PIV cards. A one-time code (from Mon
-- espace after a second factor, or given by an administrator) lets
-- libreds-cli reset the PIN with the sealed PUK, then set a new PUK.
ALTER TABLE smartcard_settings ADD COLUMN self_unblock boolean NOT NULL DEFAULT true;

-- The PUK given to libreds-cli to set, sealed like puk, until libreds-cli
-- confirms it is on the card (then it becomes puk). A card may hold either
-- while it is set: both are tried.
ALTER TABLE smartcards ADD COLUMN puk_next bytea;

-- Codes of both kinds share the table: enroll (a card or its renewal) and
-- unblock (card_id is the card to unblock).
ALTER TABLE smartcard_enrollments ADD COLUMN purpose text NOT NULL DEFAULT 'enroll' CHECK (purpose IN ('enroll', 'unblock'));
