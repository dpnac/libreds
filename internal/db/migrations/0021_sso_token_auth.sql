-- How an application with a secret sends it to the token endpoint:
--   client_secret_basic  HTTP Basic header (default, as before);
--   client_secret_post   form fields client_id and client_secret, for
--                        applications that only know this method.
-- Browser applications have no secret: the value is not used for them.
ALTER TABLE sso_clients
    ADD COLUMN token_auth text NOT NULL DEFAULT 'client_secret_basic'
        CHECK (token_auth IN ('client_secret_basic', 'client_secret_post'));
