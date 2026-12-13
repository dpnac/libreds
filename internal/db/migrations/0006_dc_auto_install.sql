-- Controllers declared by a setup wizard are installed (provision or join)
-- as soon as their companion enrolls, without a click in the console.
ALTER TABLE domain_controllers ADD COLUMN auto_install boolean NOT NULL DEFAULT false;
