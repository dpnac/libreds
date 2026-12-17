-- A failed task an administrator has looked at: it no longer counts in
-- "Tâches en échec" but stays listed (with who acknowledged it, when).
ALTER TABLE tasks
    ADD COLUMN acknowledged_at timestamptz,
    ADD COLUMN acknowledged_by text;
