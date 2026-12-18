-- 0.8.1: cards enrolled through their own middleware (Windows smart card
-- key storage provider, PKCS#11) besides PIV ones. A token has no PUK or
-- management key kept by LibreDS: its administration code is left to
-- whoever issued it.
ALTER TABLE smartcards ADD COLUMN card_kind text NOT NULL DEFAULT 'piv' CHECK (card_kind IN ('piv', 'token'));
