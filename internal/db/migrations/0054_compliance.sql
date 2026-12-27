-- Compliance (0.20.0): a tamper-evident audit trail, retention periods per
-- log and the requests of the persons (GDPR: export, erasure).
--
-- Audit chain: every audit event is sealed by the primary, in the order it
-- sees them committed, into a hash chain (audit_seals). The personal
-- fields of an event are hashed apart with a salt of their own (pii_hash),
-- so that an erasure can replace them and drop the salt: the chain still
-- verifies, and what was erased can no longer be guessed from the hash.

CREATE TABLE audit_chain (
    id            boolean PRIMARY KEY DEFAULT true CHECK (id),
    -- The last link (0: none yet).
    head_seq      bigint NOT NULL DEFAULT 0,
    head_hash     bytea NOT NULL DEFAULT '\x',
    -- Ed25519 key signing the anchors: private part sealed (additional
    -- data "audit-anchor").
    anchor_key    bytea,
    anchor_public bytea,
    -- Key of the pseudonyms, sealed ("audit-pseudonym").
    pseudonym_key bytea,
    last_anchor_at timestamptz,
    -- Last verification of the whole chain.
    verified_at   timestamptz,
    verify_result jsonb
);
INSERT INTO audit_chain DEFAULT VALUES;

-- Events written but not sealed yet (filled by a trigger, in the
-- transaction of the event).
CREATE TABLE audit_pending (
    event_id bigint PRIMARY KEY REFERENCES audit_events (id) ON DELETE CASCADE
);
INSERT INTO audit_pending (event_id) SELECT id FROM audit_events;

CREATE FUNCTION audit_events_pending() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO audit_pending (event_id) VALUES (NEW.id);
    RETURN NULL;
END;
$$;
CREATE TRIGGER audit_events_pending
    AFTER INSERT ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_pending();

CREATE TABLE audit_seals (
    event_id  bigint PRIMARY KEY REFERENCES audit_events (id) ON DELETE CASCADE,
    seq       bigint NOT NULL UNIQUE,
    -- NULL once the personal fields were pseudonymized (erased_by).
    salt      bytea,
    pii_hash  bytea NOT NULL,
    hash      bytea NOT NULL,
    erased_by uuid,
    CHECK ((salt IS NULL) = (erased_by IS NOT NULL))
);

-- Signed anchors: the chain's head every day (also sent to the GELF
-- server and the webhooks as audit.anchor), and the last link deleted by
-- each retention purge, where the verification starts.
CREATE TABLE audit_anchors (
    id         bigserial PRIMARY KEY,
    kind       text NOT NULL CHECK (kind IN ('daily', 'purge')),
    seq        bigint NOT NULL,
    hash       bytea NOT NULL,
    signed_at  timestamptz NOT NULL,
    signature  bytea NOT NULL,
    -- purge: events deleted.
    purged     bigint NOT NULL DEFAULT 0
);
CREATE INDEX audit_anchors_seq_idx ON audit_anchors (kind, seq);

-- Audit events stay immutable, except for the pseudonymization of their
-- personal fields by an erasure, and their deletion by the retention
-- purge: both done by LibreDS in a transaction that says so.
CREATE OR REPLACE FUNCTION audit_events_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF current_setting('libreds.audit_purge', true) = 'on' THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'audit_events rows are only deleted by the retention purge';
    END IF;
    IF current_setting('libreds.audit_pseudonymize', true) = 'on'
       AND NEW.id = OLD.id AND NEW.occurred_at = OLD.occurred_at
       AND NEW.actor_id IS NOT DISTINCT FROM OLD.actor_id AND NEW.request_id = OLD.request_id
       AND NEW.action = OLD.action AND NEW.target_type = OLD.target_type
       AND NEW.target_id = OLD.target_id AND NEW.outcome = OLD.outcome THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'audit_events rows are immutable';
END;
$$;
CREATE TRIGGER audit_events_no_delete
    BEFORE DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_immutable();

-- Retention, per group of logs (days).
CREATE TABLE retention_settings (
    id            boolean PRIMARY KEY DEFAULT true CHECK (id),
    -- Audit and sign-ins (audit_events), requests of the persons closed.
    audit_days    integer NOT NULL DEFAULT 365 CHECK (audit_days BETWEEN 90 AND 3650),
    -- RADIUS and TACACS+ authentications.
    network_days  integer NOT NULL DEFAULT 90 CHECK (network_days BETWEEN 7 AND 3650),
    -- Webhook deliveries, GELF queue, resolved health alerts, update
    -- and backup history.
    delivery_days integer NOT NULL DEFAULT 30 CHECK (delivery_days BETWEEN 7 AND 3650),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    updated_by    text NOT NULL DEFAULT '',
    last_purge_at timestamptz,
    -- No purge before: a day after the upgrade, time to set the retention.
    purge_after   timestamptz NOT NULL DEFAULT now() + interval '1 day',
    last_purge    jsonb NOT NULL DEFAULT '{}'
);
INSERT INTO retention_settings DEFAULT VALUES;

-- Requests of the persons: access (export of their data) and erasure,
-- with the deadline of the GDPR (one month, three when extended).
CREATE TABLE privacy_requests (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind             text NOT NULL CHECK (kind IN ('export', 'erase')),
    status           text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'done', 'rejected')),
    -- Who the request is about, as shown; the pseudonym once erased.
    subject          text NOT NULL,
    -- objectGUID of the account (lower case), when known.
    subject_guid     text NOT NULL DEFAULT '',
    -- Logins, addresses and names looked for in the logs; emptied once
    -- erased.
    identifiers      text[] NOT NULL DEFAULT '{}',
    pseudonym        text NOT NULL DEFAULT '',
    received_at      timestamptz NOT NULL,
    due_at           timestamptz NOT NULL,
    extended         boolean NOT NULL DEFAULT false,
    extension_reason text NOT NULL DEFAULT '',
    notes            text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    created_by       text NOT NULL DEFAULT '',
    exported_at      timestamptz,
    closed_at        timestamptz,
    closed_by        text NOT NULL DEFAULT '',
    reason           text NOT NULL DEFAULT '',
    result           jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX privacy_requests_open_idx ON privacy_requests (due_at) WHERE status = 'open';
