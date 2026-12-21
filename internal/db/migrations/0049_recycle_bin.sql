-- Recycle bin (0.15.0): when LibreDS deletes a user, a group or an OU, it
-- keeps a copy of what the directory drops from the tombstone (attributes,
-- memberships, shared mailbox access), so that a restore brings the object
-- back whole. Objects deleted elsewhere have no row and come back bare.

CREATE TABLE recycle_bin (
    -- objectGUID of the deleted object (lower case).
    object_guid  text PRIMARY KEY,
    kind         text NOT NULL CHECK (kind IN ('user', 'group', 'ou')),
    name         text NOT NULL,
    dn           text NOT NULL,
    -- NULL once forgotten ("delete permanently"): the object is hidden.
    snapshot     jsonb,
    deleted_by   text NOT NULL DEFAULT '',
    deleted_at   timestamptz NOT NULL DEFAULT now(),
    forgotten_at timestamptz,
    forgotten_by text NOT NULL DEFAULT '',
    CHECK ((snapshot IS NULL) = (forgotten_at IS NOT NULL))
);
