-- The bind job now also repairs what earlier companions left out: Samba's
-- DNS forwarder when systemd-resolved hid the upstream servers, the
-- routing of the domain's names to Samba under systemd-resolved, and the
-- sessions of domain accounts on the controllers (Domain Admins only, with
-- a shell and a home directory). Run it again on every installed
-- controller.
UPDATE domain_controllers SET samba_bound = false;
