# Wi-Fi et VPN (RADIUS / 802.1X)

LibreDS 0.7.0 installe et configure **FreeRADIUS** sur chaque contrôleur de domaine. Les bornes Wi-Fi
(WPA2/WPA3-Entreprise), les commutateurs (802.1X filaire) et les passerelles VPN authentifient les
comptes de l'annuaire avec leur mot de passe habituel. Les politiques choisissent les groupes autorisés et
le VLAN attribué ; chaque authentification est visible dans la console.

Pour l'administration des commutateurs, routeurs et pare-feu (niveau de privilège, commandes autorisées),
voir [TACACS+](tacacs.md).

FreeRADIUS n'est jamais modifié à la main : `libreds-dc` écrit sa configuration à partir de la console
et la vérifie (`freeradius -XC`) avant de l'appliquer.

## Méthodes

| Méthode | Usage | Mot de passe vérifié par |
|---|---|---|
| PEAP-MSCHAPv2 | Wi-Fi, 802.1X filaire (Windows, macOS, iOS, Android, Linux) | Samba (`ntlm_auth`) |
| PAP | VPN, équipements qui envoient le mot de passe (dans RADIUS, chiffré par le secret partagé) | Samba (`ntlm_auth`) |
| MS-CHAP / MS-CHAPv2 | VPN | Samba (`ntlm_auth`) |
| EAP-TLS (0.8.4) | Wi-Fi, 802.1X filaire, VPN avec une carte à puce, une clé PIV ou un token | certificat de la carte (FreeRADIUS), carte active (LibreDS) |

En 802.1X, MSCHAPv2 n'est accepté qu'**à l'intérieur du tunnel PEAP** (0.7.2) : un appareil qui le propose
directement est refusé.

Le mot de passe n'est jamais stocké par LibreDS ni par FreeRADIUS : le contrôleur le vérifie auprès de
Samba. Un compte désactivé, expiré, verrouillé ou dont le mot de passe a expiré est refusé.

Identifiants acceptés : `emma.moreau`, `ENTREPRISE\emma.moreau` ou `emma.moreau@entreprise.lan`
(majuscules indifférentes).

## Activer

Page **Wi-Fi, VPN & réseau** (Authentification), onglet **RADIUS**, permission `policies.write` : cocher
**Activer RADIUS**. À leur synchronisation suivante (une minute au plus), les contrôleurs à jour
(`libreds-dc` 0.7.0) :

1. installent le paquet `freeradius` (`apt-get install`, nouvel essai toutes les 10 minutes en cas
   d'échec) ;
2. autorisent MS-CHAPv2 dans Samba : `ntlm auth = mschapv2-and-ntlmv2-only` dans `smb.conf` (section
   `[global]`), puis `smbcontrol all reload-config`. NTLMv1 reste refusé pour les autres usages ;
3. écrivent `/etc/freeradius/3.0/mods-available/libreds` et `sites-available/libreds` (liens dans
   `*-enabled`), et retirent les liens Debian `mods-enabled/eap`, `sites-enabled/default` et
   `sites-enabled/inner-tunnel` (restaurés à la désactivation) ;
4. installent le certificat du serveur, vérifient la configuration et redémarrent `freeradius`.

La carte **Serveurs RADIUS** montre l'état de chaque contrôleur (en service, erreur, version de
FreeRADIUS, certificat).

### Réseau

Ouvrir vers les adresses des **deux** contrôleurs, depuis les équipements réseau :

- UDP **1812** : authentification ;
- UDP **1813** : comptabilité (acceptée, non conservée par LibreDS).

Déclarer les deux contrôleurs comme serveurs RADIUS sur chaque équipement : si l'un est arrêté, l'autre
répond.

## Clients RADIUS

Un client est un équipement (ou un réseau d'équipements) autorisé à interroger les contrôleurs :
**+ Client RADIUS**, puis :

- **Nom** et description ;
- **Adresse** : une adresse IPv4 (`192.0.2.10`) ou un réseau (`192.0.2.0/28` pour un groupe de bornes).
  IPv6 n'est pas encore pris en charge (`ipv4_only`) ;
- **Secret partagé** : généré par LibreDS (24 caractères, recommandé) ou saisi (8 à 128 caractères ASCII
  imprimables, sans guillemet, barre oblique inverse ni `$`, que FreeRADIUS interpréterait).
- **Exiger Message-Authenticator** (coché par défaut, 0.7.6) : protection contre **BlastRADIUS**
  (CVE-2024-3596), qui permet à un attaquant placé sur le réseau entre l'équipement et le contrôleur de
  transformer un refus en acceptation. Les requêtes sans l'attribut `Message-Authenticator` sont ignorées
  (`require_message_authenticator = yes`). Décocher seulement pour un équipement ancien qui ne l'envoie
  pas en PAP ou MS-CHAP (les requêtes EAP le contiennent toujours) : FreeRADIUS l'exige alors dès qu'il
  l'a reçu une fois de ce client (`auto`). La console signale ces clients (« Message-Authenticator non
  exigé »). Tous les clients refusent par ailleurs un `Proxy-State` sans `Message-Authenticator`
  (`limit_proxy_state = yes`) ; les réponses des contrôleurs contiennent toujours l'attribut.

Le secret n'est affiché **qu'une fois** : le saisir sur l'équipement. LibreDS le conserve scellé avec la
clé maîtresse (il doit le transmettre à FreeRADIUS) ; il n'apparaît ni dans l'audit ni dans les journaux.
**Nouveau secret** en génère un autre (l'ancien cesse de fonctionner dès la synchronisation suivante des
contrôleurs). Un client désactivé n'est plus écouté. Un client nommé par une politique ne peut pas être
supprimé (`radius_client_in_use`).

Sur l'équipement : serveurs RADIUS = adresses des deux contrôleurs, port 1812 (comptabilité 1813), le
secret.

## Politiques

Onglet **Politiques**, **+ Politique** :

- **Groupes** : les membres (groupes imbriqués compris) sont autorisés. « Domain Users » couvre tous les
  comptes actifs ;
- **Clients** : tous (y compris ceux ajoutés plus tard) ou une liste ;
- **VLAN attribué** : numéro (1 à 4094) ou nom ; vide, l'équipement garde son VLAN par défaut. Envoyé
  avec les attributs `Tunnel-Type = VLAN`, `Tunnel-Medium-Type = IEEE-802`, `Tunnel-Private-Group-Id`.

Les politiques sont évaluées **dans l'ordre** (flèches ↑ ↓) : la première dont les groupes contiennent le
compte et qui couvre le client donne l'accès et son VLAN. Aucune politique : accès refusé, même avec un
bon mot de passe. Les comptes désactivés ne figurent jamais dans les politiques envoyées aux contrôleurs.

Les membres des groupes sont relus à chaque synchronisation (cache de 30 secondes) : un ajout ou un retrait
de groupe prend effet en une minute environ.

## Certificat du serveur (PEAP)

Pour PEAP, l'appareil vérifie le certificat du contrôleur. Chaque contrôleur reçoit un certificat
(renouvelé 30 jours avant l'échéance) au nom **`radius.<domaine AD>`** (par exemple
`radius.entreprise.lan`) et au nom complet du contrôleur :

- signé par la **CA interne de la console** (13 mois) quand le TLS automatique est utilisé : les ordinateurs
  inscrits par `libreds-agent` lui font déjà confiance ;
- sinon **auto-signé** par le contrôleur (2 ans, signalé dans la carte **Serveurs RADIUS**).

La carte **Certificat du serveur** donne le nom à vérifier, l'empreinte SHA-256 de la CA et le bouton
**Télécharger la CA** (`GET /api/v1/radius/ca`). Sur les téléphones et tablettes : installer la CA, puis
dans le profil Wi-Fi choisir PEAP, MSCHAPv2 en phase 2, cette CA et le domaine `radius.entreprise.lan`.
Ne pas choisir « Ne pas valider » : un faux point d'accès pourrait capturer les échanges.

La clé privée du certificat (ECDSA P-256) est créée sur le contrôleur (`/etc/libreds-dc/radius.key`)
et n'en sort jamais : seule une demande de signature est envoyée à la console.

## EAP-TLS : carte à puce, clé PIV, token (0.8.4)

Les utilisateurs qui ont une [carte à puce ou un token](cartes-a-puce.md) se connectent au Wi-Fi, au
802.1X filaire ou au VPN **avec le certificat de leur carte** et son code PIN, sans mot de passe.

Activation : page **RADIUS**, case **EAP-TLS par carte à puce** (les cartes à puce doivent être activées).
À la synchronisation suivante, chaque contrôleur :

- configure FreeRADIUS pour accepter, en EAP-TLS, les certificats signés par l'**autorité des cartes à puce**
  (`/etc/freeradius/3.0/libreds/clients.pem`), à côté de PEAP qui ne change pas ;
- reçoit la liste des **certificats actuels des cartes actives** : une carte suspendue, révoquée ou remplacée
  par un renouvellement est refusée dans la minute (raison « certificat refusé »), sans attendre la liste de
  révocation ;
- applique les **politiques du compte de la carte** (groupes, client, VLAN), quel que soit l'identifiant que
  l'appareil annonce. Le journal indique la méthode **EAP-TLS**.

Le serveur présente le même certificat qu'en PEAP (`radius.<domaine AD>`) : l'appareil doit le vérifier de la
même façon.

Postes :

- **Windows** : profil Wi-Fi ou filaire en *Microsoft : carte à puce ou autre certificat*, avec *Utiliser ma
  carte à puce* ; serveur `radius.entreprise.lan`, autorité de confiance « CA interne de la console ». Le PIN
  est demandé à la connexion.
- **Linux** (NetworkManager / wpa_supplicant) : sécurité *TLS*, identité = identifiant, certificat utilisateur
  et clé privée = l'URI PKCS#11 de la carte (`pkcs11:…`, avec OpenSC ou le module du fabricant), CA = CA
  interne, domaine `radius.entreprise.lan`.
- **VPN** : la passerelle doit proposer EAP-TLS en RADIUS (IKEv2 EAP, par exemple) ; sinon garder PAP ou
  MS-CHAPv2 avec le mot de passe.
- **Fichier .p12** (0.8.6) : un [fichier de certificat](cartes-a-puce.md#fichier-p12-sur-clé-usb-086) importé
  sur le poste est accepté de la même façon (Windows : *Utiliser un certificat sur cet ordinateur* ; Linux :
  le fichier `.p12` et son mot de passe).

Les certificats d'ordinateurs (authentification de la machine avant l'ouverture de session) ne sont pas encore
pris en charge.

## VPN

Choisir PAP ou MS-CHAPv2 dans la passerelle, déclarer les contrôleurs comme serveurs RADIUS et ajouter
une politique pour le client « Passerelle VPN » avec les groupes autorisés. Le VLAN est ignoré par la
plupart des passerelles ; certaines s'en servent pour choisir un profil.

## Journal

Onglet **Journal** : date, compte, adresse MAC de l'appareil (`Calling-Station-Id`), client, méthode,
résultat, raison du refus, VLAN et contrôleur. Recherche par compte ou adresse MAC, filtres par résultat
et par client. Conservé **90 jours**.

| Raison | Signification |
|---|---|
| mot de passe incorrect | mot de passe refusé par Samba |
| compte inconnu | aucun compte de ce nom |
| compte désactivé | compte désactivé dans l'annuaire |
| compte expiré | date d'expiration du compte dépassée |
| compte verrouillé | trop d'échecs (verrouillage de l'annuaire) |
| mot de passe expiré | le compte doit changer son mot de passe |
| aucune politique | mot de passe bon, mais aucune politique ne couvre ce compte et ce client |
| certificat refusé | EAP-TLS : certificat de l'autorité des cartes qui n'est pas celui d'une carte active (carte suspendue, révoquée, remplacée) |

Les refus d'un équipement inconnu ou d'un secret erroné n'atteignent pas LibreDS : voir le journal de
FreeRADIUS sur le contrôleur.

## Dépannage

```sh
sudo journalctl -u freeradius -e          # refus d'un client inconnu, secret erroné
sudo journalctl -u libreds-dc -e          # installation, configuration, certificats
sudo freeradius -XC -d /etc/freeradius/3.0  # vérifier la configuration
```

Un équipement qui n'obtient **aucune réponse** (ni acceptation ni refus) alors que le secret est bon
n'envoie probablement pas `Message-Authenticator` : l'activer sur l'équipement (souvent « Message
Authenticator » ou « BlastRADIUS protection »), ou, à défaut, décocher l'option sur le client RADIUS.

Pour suivre une authentification en détail : arrêter le service, lancer `sudo freeradius -X`, refaire
l'essai, puis `Ctrl+C` et `sudo systemctl start freeradius`.

Essai depuis un contrôleur (paquet `freeradius-utils`), avec un client RADIUS déclaré pour `127.0.0.1` :

```sh
radtest -t pap emma.moreau 'MotDePasse' 127.0.0.1 0 'secret-du-client'
```

Fonctionnement interne : FreeRADIUS appelle `libreds-dc radius-helper`, qui passe la demande au compagnon
par le socket `/run/libreds-dc/radius.sock` (0660, groupe `freerad`) ; le compagnon vérifie le mot de passe
avec `ntlm_auth` (paquet `winbind`, dépendance de `libreds-dc`), choisit la politique et enregistre
l'événement, envoyé à la console à la synchronisation suivante.

## Désactiver

Décocher **Activer RADIUS** : les contrôleurs retirent leurs fichiers, restaurent les liens Debian et
arrêtent `freeradius` (`systemctl disable --now`). Le paquet `freeradius` et le réglage `ntlm auth` de
Samba sont conservés. Les clients, politiques et journal restent dans la console.

Avant de désinstaller `libreds-dc` d'un contrôleur, désactiver RADIUS (ou arrêter `freeradius`) : sans le
compagnon, FreeRADIUS refuse toutes les authentifications.

## API

| Méthode | Chemin | Permission |
|---|---|---|
| GET / PUT | `/api/v1/radius/settings` | `devices.read` / `policies.write` |
| GET | `/api/v1/radius/ca` | `devices.read` |
| GET / POST | `/api/v1/radius/clients` | `devices.read` / `policies.write` |
| PATCH / DELETE | `/api/v1/radius/clients/{id}` | `policies.write` |
| POST | `/api/v1/radius/clients/{id}/secret` | `policies.write` |
| GET / POST | `/api/v1/radius/rules` | `devices.read` / `policies.write` |
| PUT | `/api/v1/radius/rules/order` | `policies.write` |
| PATCH / DELETE | `/api/v1/radius/rules/{id}` | `policies.write` |
| GET | `/api/v1/radius/events` | `devices.read` |

Audit : `radius.settings_update`, `radius.client_create`, `radius.client_update`, `radius.client_secret`,
`radius.client_delete`, `radius.rule_create`, `radius.rule_update`, `radius.rules_order`,
`radius.rule_delete`, `radius.server_cert` (jamais de secret).
