-- Account templates: defaults applied when creating a user (OU, groups,
-- title, department).
CREATE TABLE user_templates (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64),
    description text NOT NULL DEFAULT '',
    ou          text NOT NULL DEFAULT '',
    groups      text[] NOT NULL DEFAULT '{}',
    title       text NOT NULL DEFAULT '',
    department  text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
