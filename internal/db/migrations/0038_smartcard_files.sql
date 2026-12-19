-- 0.8.6: certificate files (.p12) on a USB storage key, for secondary
-- uses (single sign-on by certificate, Wi-Fi / VPN by EAP-TLS, S/MIME).
-- Less safe than a card (the file can be copied, nothing blocks a guessed
-- password): off by default, and their certificates never open a Windows
-- or Linux session (no UPN, no smart card logon usage).
ALTER TABLE smartcard_settings ADD COLUMN allow_files boolean NOT NULL DEFAULT false;
ALTER TABLE smartcards DROP CONSTRAINT smartcards_card_kind_check;
ALTER TABLE smartcards ADD CONSTRAINT smartcards_card_kind_check CHECK (card_kind IN ('piv', 'token', 'file'));
