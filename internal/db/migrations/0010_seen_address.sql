-- The address a controller's companion reaches the console from. Behind a
-- NAT (a NetBird routing peer, for instance) it differs from the declared
-- address: the primary also lets it pull SYSVOL.
ALTER TABLE domain_controllers ADD COLUMN seen_address inet;
