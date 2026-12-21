-- Conditional access (0.12.0): rules evaluated by the single sign-on at
-- each sign-in (Mon espace and the applications), after the password.
-- The administration console is not concerned: it always asks for its
-- own second factor.

-- Named networks: address ranges a rule can test.
CREATE TABLE ca_networks (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL,
    description text NOT NULL DEFAULT '',
    cidrs       text[] NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX ca_networks_name_key ON ca_networks (lower(name));

CREATE TABLE ca_rules (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name           text NOT NULL,
    description    text NOT NULL DEFAULT '',
    -- on: applied; report: evaluated and logged, never applied; off.
    state          text NOT NULL DEFAULT 'report' CHECK (state IN ('on', 'report', 'off')),
    -- Directory groups (objectGUID, nested membership); none: everyone.
    include_groups text[] NOT NULL DEFAULT '{}',
    -- Accounts never concerned (emergency accounts).
    exclude_groups text[] NOT NULL DEFAULT '{}',
    -- Application client ids, 'libreds:account' for Mon espace; none:
    -- every application and Mon espace.
    apps           text[] NOT NULL DEFAULT '{}',
    condition      text NOT NULL
                   CHECK (condition IN ('always', 'outside_networks', 'inside_networks', 'new_ip', 'not_domain_device')),
    networks       uuid[] NOT NULL DEFAULT '{}',
    action         text NOT NULL CHECK (action IN ('mfa', 'smartcard', 'block')),
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX ca_rules_name_key ON ca_rules (lower(name));

-- The "new address" condition reads the successful sign-ins of an account.
CREATE INDEX audit_events_sso_sign_in_idx ON audit_events (target_id, occurred_at)
    WHERE action = 'sso.sign_in' AND outcome = 'success';
