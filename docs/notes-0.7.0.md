# LibreDS 0.7.0 — notes de version

Wi-Fi d'entreprise, 802.1X filaire et VPN avec les comptes de l'annuaire : FreeRADIUS installé et
configuré par LibreDS sur les deux contrôleurs. Voir [radius.md](radius.md).

## Nouveautés

- Page **Wi-Fi & VPN (RADIUS)** (Authentification) : activation, état de FreeRADIUS sur chaque
  contrôleur, certificat du serveur et CA à installer sur les téléphones, méthodes.
- **Clients RADIUS** (bornes, commutateurs, passerelles VPN ; adresse IPv4 ou réseau) avec secret
  partagé généré ou saisi, affiché une seule fois, scellé avec la clé maîtresse, renouvelable.
- **Politiques** ordonnées : groupes autorisés (groupes imbriqués compris), clients concernés, VLAN
  attribué (numéro ou nom). Aucune politique : accès refusé.
- Méthodes : **PEAP-MSCHAPv2** (Wi-Fi, 802.1X filaire), **PAP** et **MS-CHAP** (VPN). Le mot de passe est
  vérifié par Samba sur le contrôleur (`ntlm_auth`) ; comptes désactivés, expirés ou verrouillés refusés.
  EAP-TLS avec les certificats machines : prochaine version.
- Certificat du serveur au nom `radius.<domaine AD>`, signé par la CA interne de la console (ou
  auto-signé sans TLS automatique), renouvelé automatiquement ; clé créée sur le contrôleur.
- **Journal** des authentifications (compte, adresse MAC, client, méthode, résultat et raison, VLAN,
  contrôleur), conservé 90 jours, avec recherche et filtres.
- `libreds-dc` 0.7.0 : installe `freeradius`, écrit et vérifie sa configuration (`freeradius -XC`, retour
  arrière en cas d'erreur), autorise MS-CHAPv2 dans Samba (`ntlm auth = mschapv2-and-ntlmv2-only`),
  commande `libreds-dc radius-helper` ; dépend désormais de `winbind` (`ntlm_auth`).
- Audit : `radius.settings_update`, `radius.client_create|update|secret|delete`,
  `radius.rule_create|update|delete`, `radius.rules_order`, `radius.server_cert`.
- API : `/radius/settings`, `/radius/ca`, `/radius/clients…`, `/radius/rules…`, `/radius/events` (voir
  [radius.md](radius.md#api)).

## Mise à jour

Sur le contrôleur principal, puis sur le réplica :

```sh
sudo apt update && sudo apt upgrade
```

Migration `0027` (tables `radius_settings`, `radius_clients`, `radius_rules`, `radius_events`,
`radius_controllers`). RADIUS est désactivé par défaut : rien ne change sur les contrôleurs tant qu'il
n'est pas activé sur la page **Wi-Fi & VPN (RADIUS)**. À l'activation, chaque contrôleur installe
`freeradius` (accès au dépôt Debian nécessaire) et modifie `ntlm auth` dans `smb.conf`.

Ouvrir UDP 1812 et 1813 vers les deux contrôleurs depuis les équipements réseau, puis déclarer les clients
RADIUS et au moins une politique.
