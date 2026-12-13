-- An instance installed on a replica controller joins the primary's
-- LibreDS: its console relays the API to the primary, the single source
-- of truth, so both consoles show and change the same state.
CREATE TABLE replica_of (
    singleton   boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    primary_url text NOT NULL,
    -- PEM certificate pinned for the primary's console (its CA).
    ca_pem      text NOT NULL,
    joined_at   timestamptz NOT NULL DEFAULT now()
);

-- On the primary: the replica's console relays the API here, so the
-- X-Forwarded-For it sends is trusted from its address.
ALTER TABLE domain_controllers ADD COLUMN console_relay boolean NOT NULL DEFAULT false;
