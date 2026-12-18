-- BlastRADIUS (CVE-2024-3596): a client can be made to always send
-- Message-Authenticator. Existing clients keep FreeRADIUS' "auto" mode
-- (required once seen) so that older equipment goes on working; the
-- console creates new clients with the requirement on.
ALTER TABLE radius_clients ADD COLUMN require_message_authenticator boolean NOT NULL DEFAULT false;
