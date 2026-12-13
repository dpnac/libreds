-- Organisation settings and planned domain controllers, entered in the
-- setup wizard. Provisioning the controllers (samba-tool) comes with the
-- directory connector; until then they stay "planned".

CREATE TABLE organization (
    -- Single row: the instance has one organisation.
    id           boolean PRIMARY KEY DEFAULT true CHECK (id),
    name         text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    ad_domain    text NOT NULL CHECK (ad_domain ~ '^[a-z0-9-]+(\.[a-z0-9-]+)+$'),
    mail_domain  text NOT NULL CHECK (mail_domain ~ '^[a-z0-9-]+(\.[a-z0-9-]+)+$'),
    netbios_name text NOT NULL CHECK (netbios_name ~ '^[A-Z0-9-]{1,15}$'),
    login_format text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE domain_controllers (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    role       text NOT NULL CHECK (role IN ('primary', 'replica')),
    hostname   text NOT NULL UNIQUE CHECK (hostname ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    address    inet NOT NULL UNIQUE,
    status     text NOT NULL DEFAULT 'planned' CHECK (status IN ('planned')),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- At most one primary controller (FSMO roles holder).
CREATE UNIQUE INDEX domain_controllers_one_primary ON domain_controllers (role) WHERE role = 'primary';

ALTER TABLE accounts
    ADD COLUMN given_name  text NOT NULL DEFAULT '',
    ADD COLUMN family_name text NOT NULL DEFAULT '';
