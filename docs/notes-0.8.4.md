# LibreDS 0.8.4 — notes de version

## Wi-Fi, 802.1X et VPN par carte à puce (EAP-TLS)

La carte à puce, la clé PIV ou le token USB ouvre aussi le Wi-Fi d'entreprise, le 802.1X filaire et les VPN
qui parlent EAP en RADIUS : le certificat de la carte et son code PIN, sans mot de passe. Détails dans
[radius.md](radius.md#eap-tls--carte-à-puce-clé-piv-token-084).

- **Réglage** : page **RADIUS**, case **EAP-TLS par carte à puce** (cartes à puce activées). PEAP, PAP et
  MS-CHAP ne changent pas.
- **Contrôleurs** : FreeRADIUS accepte en EAP-TLS les certificats de l'autorité des cartes ; le compagnon vérifie
  ensuite que c'est le **certificat actuel d'une carte active** (liste envoyée à chaque synchronisation : une
  suspension ou une révocation s'applique dans la minute) puis applique les **politiques du compte de la
  carte** (groupes, client, VLAN), quel que soit l'identifiant annoncé.
- **Journal** : méthode **EAP-TLS**, nouvelle raison « certificat refusé ».
- **API** : `eap_tls` dans `GET|PUT /api/v1/radius/settings` (audit `radius.settings_update`), `smartcards`
  dans la réponse.
- Migration `0036` (colonne `radius_settings.eap_tls`).

Mise à jour : les contrôleurs doivent être en 0.8.4 (`libreds-dc`) pour appliquer EAP-TLS ; un compagnon plus
ancien continue de servir PEAP, PAP et MS-CHAP. Côté postes, créer un profil Wi-Fi ou filaire « carte à puce
ou autre certificat » (Windows) ou TLS avec l'URI PKCS#11 de la carte (Linux).

## Console sur téléphone

Le menu de la console s'ouvre désormais en tiroir sur le côté (bouton ☰) au lieu de s'étaler au-dessus de la
page : voile sombre derrière, fermeture par ✕, par un appui hors du menu, par Échap ou en choisissant une page.
L'en-tête reste visible en haut de l'écran pendant le défilement.

Test : FreeRADIUS 3.2 réel avec `eapol_test` (EAP-TLS) : carte active acceptée avec son VLAN, certificat non
listé refusé par le compagnon, certificat d'une autre autorité refusé par FreeRADIUS, PEAP inchangé.
