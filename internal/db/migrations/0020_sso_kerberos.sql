-- Kerberos sign-in to the single sign-on: the service account holding the
-- HTTP service principal of the SSO name, and its password (sealed).
CREATE TABLE sso_kerberos (
    id         boolean PRIMARY KEY DEFAULT true CHECK (id),
    enabled    boolean NOT NULL DEFAULT false,
    account    text NOT NULL,
    realm      text NOT NULL,
    spns       text[] NOT NULL,
    kvno       integer NOT NULL,
    secret     bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    rotated_at timestamptz NOT NULL DEFAULT now()
);
