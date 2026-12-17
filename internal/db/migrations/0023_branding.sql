-- Look of the sign-in pages, Mon espace and the console: one row.
CREATE TABLE branding (
    id               boolean PRIMARY KEY DEFAULT true CHECK (id),
    display_name     text NOT NULL DEFAULT '',
    primary_color    text NOT NULL DEFAULT '',
    background_color text NOT NULL DEFAULT '',
    welcome_text     text NOT NULL DEFAULT '',
    help_text        text NOT NULL DEFAULT '',
    footer           text NOT NULL DEFAULT '',
    links            jsonb NOT NULL DEFAULT '[]',
    logo             bytea,
    logo_type        text NOT NULL DEFAULT '',
    background       bytea,
    background_type  text NOT NULL DEFAULT '',
    updated_at       timestamptz NOT NULL DEFAULT now(),
    updated_by       text NOT NULL DEFAULT ''
);
