-- Samba listens on the controller's declared address only. Controllers
-- installed before that was the default get a bind_address job once.
ALTER TABLE domain_controllers ADD COLUMN samba_bound boolean NOT NULL DEFAULT false;
