-- Applications (web) allowed to get a token without a user (client
-- credentials grant): some appliances check their identifier and secret
-- this way. The token gives no access to the LibreDS API (service
-- accounts only) and carries no user. Off by default.
ALTER TABLE sso_clients
    ADD COLUMN client_credentials boolean NOT NULL DEFAULT false;
