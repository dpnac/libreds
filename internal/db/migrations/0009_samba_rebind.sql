-- Samba was limited to "interfaces = lo ADDR": it ignores a bare address on
-- a point-to-point interface without a peer address (WireGuard, so
-- NetBird), and then served the loopback only. The bind job now writes
-- ADDR/LENGTH and restarts Samba when it does not answer on ADDR: run it
-- again on every installed controller.
UPDATE domain_controllers SET samba_bound = false;
