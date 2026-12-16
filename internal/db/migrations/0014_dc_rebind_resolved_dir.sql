-- The 0.1.1 companion created /etc/systemd/resolved.conf.d readable by
-- root only (its unit runs with UMask=0077): systemd-resolved ignored the
-- drop-in routing the domain to Samba, so Kerberos and the replication
-- between controllers could not resolve the domain's names. The bind job
-- (dcproto.BindRevision 2) opens the directory: run it again on every
-- installed controller.
UPDATE domain_controllers SET samba_bound = false;
