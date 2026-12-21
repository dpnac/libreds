-- Signed webhooks (0.14.0): every audit event an endpoint subscribes to is
-- sent to it as a signed HTTP POST. The deliveries are queued by a trigger
-- on audit_events, in the transaction of the change: an event cannot be
-- lost between the change and its delivery.

CREATE TABLE webhooks (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name            text NOT NULL DEFAULT '',
    url             text NOT NULL,
    -- Audit actions: exact ("user.create"), a family ("user.*") or "*".
    events          text[] NOT NULL,
    -- Also send the events whose outcome is a failure.
    include_failures boolean NOT NULL DEFAULT false,
    enabled         boolean NOT NULL DEFAULT true,
    -- Extra CA certificates (PEM) trusted for this endpoint.
    ca_certificate  text NOT NULL DEFAULT '',
    -- Signing secret, sealed (additional data "webhook:<id>").
    secret          bytea NOT NULL,
    secret_hint     text NOT NULL DEFAULT '',
    -- The secret replaced by a rotation, still used to sign until then.
    previous_secret bytea,
    previous_until  timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    last_attempt_at timestamptz,
    last_success_at timestamptz,
    last_status     integer,
    last_error      text NOT NULL DEFAULT '',
    -- Failed attempts in a row.
    failures        integer NOT NULL DEFAULT 0
);

CREATE TABLE webhook_deliveries (
    id              bigserial PRIMARY KEY,
    webhook_id      uuid NOT NULL REFERENCES webhooks (id) ON DELETE CASCADE,
    event_id        bigint NOT NULL REFERENCES audit_events (id) ON DELETE CASCADE,
    event_type      text NOT NULL,
    state           text NOT NULL DEFAULT 'pending'
                    CHECK (state IN ('pending', 'delivered', 'failed')),
    attempts        integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_status     integer,
    last_error      text NOT NULL DEFAULT '',
    duration_ms     integer,
    created_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz
);
CREATE INDEX webhook_deliveries_due_idx ON webhook_deliveries (next_attempt_at) WHERE state = 'pending';
CREATE INDEX webhook_deliveries_hook_idx ON webhook_deliveries (webhook_id, id DESC);
CREATE INDEX webhook_deliveries_event_idx ON webhook_deliveries (event_id);
CREATE INDEX webhook_deliveries_finished_idx ON webhook_deliveries (finished_at) WHERE state <> 'pending';

CREATE FUNCTION webhook_enqueue() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    -- A test sends its own ping: never the event recording it.
    IF NEW.action = 'webhook.test' THEN
        RETURN NULL;
    END IF;
    INSERT INTO webhook_deliveries (webhook_id, event_id, event_type)
    SELECT w.id, NEW.id, NEW.action
    FROM webhooks w
    WHERE w.enabled
      AND (NEW.outcome = 'success' OR w.include_failures)
      AND EXISTS (
          SELECT 1 FROM unnest(w.events) AS e
          WHERE e = '*' OR e = NEW.action
             OR (right(e, 2) = '.*' AND starts_with(NEW.action, left(e, -1))));
    RETURN NULL;
END;
$$;
CREATE TRIGGER audit_events_webhooks
    AFTER INSERT ON audit_events
    FOR EACH ROW EXECUTE FUNCTION webhook_enqueue();
