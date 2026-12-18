-- Organisational units holding service accounts: their members never sign
-- in to the single sign-on (and are never asked to set up a second factor).
ALTER TABLE sso_settings ADD COLUMN service_ous text[] NOT NULL DEFAULT '{}';
