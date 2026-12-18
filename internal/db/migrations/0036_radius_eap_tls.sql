-- EAP-TLS (Wi-Fi, VPN) with the certificates of the smart card authority:
-- cards and tokens, checked by FreeRADIUS on the controllers.
ALTER TABLE radius_settings ADD COLUMN eap_tls boolean NOT NULL DEFAULT false;
