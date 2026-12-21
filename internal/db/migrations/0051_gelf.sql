-- Supervision (0.16.0): export to a GELF server (Graylog) and health
-- alerts. The events are queued in gelf_outbox, in the transaction that
-- writes them for the audit and the RADIUS / TACACS+ logs (triggers), by
-- the server for the others (sign-in attempts, refused tokens, health),
-- then sent by the primary.

CREATE TABLE gelf_settings (
    id             boolean PRIMARY KEY DEFAULT true CHECK (id),
    enabled        boolean NOT NULL DEFAULT false,
    host           text NOT NULL DEFAULT '',
    port           integer NOT NULL DEFAULT 12201 CHECK (port BETWEEN 1 AND 65535),
    transport      text NOT NULL DEFAULT 'tcp' CHECK (transport IN ('udp', 'tcp', 'tls')),
    -- PEM certificate of the authority of the server (tls), besides the
    -- system's and the console's internal one.
    ca_certificate text NOT NULL DEFAULT '',
    -- GELF "host" field; empty: the name of the machine.
    source         text NOT NULL DEFAULT '',
    streams        text[] NOT NULL DEFAULT '{audit,sign_ins,attempts,tokens,health,network}',
    updated_at     timestamptz NOT NULL DEFAULT now(),
    updated_by     text NOT NULL DEFAULT '',
    -- Delivery state.
    last_sent_at   timestamptz,
    last_error     text NOT NULL DEFAULT '',
    last_error_at  timestamptz,
    -- Events dropped when the queue was full (since the export was turned
    -- on), the last ones at dropped_at.
    dropped        bigint NOT NULL DEFAULT 0,
    dropped_at     timestamptz
);
INSERT INTO gelf_settings DEFAULT VALUES;

CREATE TABLE gelf_outbox (
    id         bigserial PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now(),
    stream     text NOT NULL,
    -- An audit, RADIUS or TACACS+ event read at sending time, or the
    -- message itself (payload: GELF fields).
    ref        text NOT NULL DEFAULT '' CHECK (ref IN ('', 'audit', 'radius', 'tacacs')),
    ref_id     bigint,
    payload    jsonb
);

-- The sign-in log (console, single sign-on, applications) is a stream of
-- its own; every other audit event is in "audit".
CREATE FUNCTION gelf_enqueue_audit() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    st text := CASE WHEN NEW.action IN ('auth.login', 'sso.sign_in', 'sso.app_access') THEN 'sign_ins' ELSE 'audit' END;
BEGIN
    INSERT INTO gelf_outbox (stream, ref, ref_id)
    SELECT st, 'audit', NEW.id FROM gelf_settings WHERE enabled AND st = ANY (streams);
    RETURN NULL;
END;
$$;
CREATE TRIGGER audit_events_gelf
    AFTER INSERT ON audit_events
    FOR EACH ROW EXECUTE FUNCTION gelf_enqueue_audit();

CREATE FUNCTION gelf_enqueue_network() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO gelf_outbox (stream, ref, ref_id)
    SELECT 'network', TG_ARGV[0], NEW.id FROM gelf_settings WHERE enabled AND 'network' = ANY (streams);
    RETURN NULL;
END;
$$;
CREATE TRIGGER radius_events_gelf
    AFTER INSERT ON radius_events
    FOR EACH ROW EXECUTE FUNCTION gelf_enqueue_network('radius');
CREATE TRIGGER tacacs_events_gelf
    AFTER INSERT ON tacacs_events
    FOR EACH ROW EXECUTE FUNCTION gelf_enqueue_network('tacacs');

-- Health alerts: one row per problem (kind + subject), raised, followed,
-- then resolved; the row is raised again if the problem comes back.
CREATE TABLE health_alerts (
    key         text PRIMARY KEY,
    kind        text NOT NULL,
    subject     text NOT NULL DEFAULT '',
    severity    text NOT NULL CHECK (severity IN ('critical', 'warning', 'info')),
    domain      text NOT NULL,
    message     text NOT NULL,
    details     jsonb,
    raised_at   timestamptz NOT NULL DEFAULT now(),
    seen_at     timestamptz NOT NULL DEFAULT now(),
    resolved_at timestamptz
);
CREATE INDEX health_alerts_open ON health_alerts (raised_at) WHERE resolved_at IS NULL;
