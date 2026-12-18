# Cartes à puce, clés PIV, tokens et PKINIT

LibreDS 0.8.0 ouvre les sessions **Windows** et **Linux** avec une **clé PIV** (YubiKey 5, Nitrokey 3,
Token2 PIV, cartes PIV avec lecteur…) et son code PIN, à la place du mot de passe de l'annuaire. Depuis la
0.8.1, les **tokens** d'entreprise sans application PIV (clés cryptographiques USB de type SafeNet eToken,
Thales IDPrime, Feitian ePass…) sont aussi pris en charge, par le pilote de leur fabricant :

- la paire de clés est **générée sur la carte** et n'en sort jamais ;
- le **code PIN** est choisi sur le poste où l'on enrôle la carte et ne le quitte pas ;
- le certificat de connexion est émis par une **autorité intégrée** à LibreDS ;
- les contrôleurs de domaine acceptent ce certificat dans Kerberos (**PKINIT**) ;
- une carte perdue est révoquée en un clic, et un départ la révoque d'office.

Le mot de passe de l'annuaire reste utilisable : la carte est un moyen de connexion de plus.

## L'autorité

L'autorité de certification des cartes est créée à la première activation : une clé RSA 3072, un
certificat valable 20 ans, nommé `LibreDS Smart Card CA`. La clé est scellée avec la clé maîtresse
(`/var/lib/libreds/master.key`) ; elle n'est jamais affichée ni exportée. Elle est distincte de la CA interne
de la console : seule elle est déclarée à Windows comme autorité de connexion (NTAuth).

LibreDS la publie dans l'annuaire, où les membres du domaine la trouvent :

- autorités racines et **NTAuthCertificates** (`CN=Public Key Services,CN=Services,CN=Configuration,…`) ;
- certificat de l'autorité (AIA) et **liste de révocation** (CDP), lus en LDAP par Windows.

Chaque certificat de connexion contient :

- l'**UPN** du compte (`emma.moreau@entreprise.fr`) ;
- l'usage « Ouverture de session par carte à puce » et l'authentification du client ;
- l'**extension SID** du compte, exigée par Windows pour la liaison forte (mise à jour KB5014754) ;
- l'adresse de la liste de révocation.

## Activer

Page **Cartes à puce** (Authentification). Lecture : permission `smartcards.read` ; réglages :
`settings.write` ; enrôlements, suspensions et révocations : `smartcards.write`.

- **Activer les cartes à puce** (désactivé par défaut) : crée l'autorité, la publie, et envoie la politique
  aux contrôleurs et aux ordinateurs ;
- **Validité des certificats** : 30 à 1 095 jours (365 par défaut) ;
- **Enrôlement depuis Mon espace** : les utilisateurs enrôlent eux-mêmes leur carte (activé par défaut).
  Décoché, seul un administrateur crée les codes d'enrôlement.

La page montre l'empreinte SHA-256 de l'autorité, sa date de fin, le numéro et la date de la liste de
révocation, et l'état de chaque contrôleur : **À jour**, **En attente** (il n'a pas encore reçu la dernière
liste) ou **Erreur**.

## Contrôleurs de domaine (PKINIT)

Le compagnon `libreds-dc` 0.8.0 fait tout, sans manipulation :

- clé RSA 2048 du KDC créée sur le contrôleur (`/etc/libreds-dc/pkinit/`, 0700) ; seule la demande de
  certificat part vers la console ;
- **certificat KDC** signé par l'autorité (nom du contrôleur et du domaine, usage KDC PKINIT), valable un an,
  renouvelé 30 jours avant la fin ou si les noms changent ;
- fichier `kdc.conf` (`enable-pkinit`, autorité, liste de révocation) chargé par le service `samba-ad-dc`
  (`KRB5_CONFIG`, fichier `samba-ad-dc.service.d/libreds-pkinit.conf`) ; Samba redémarre quand cette
  configuration ou le certificat KDC change (activation, renouvellement annuel) ;
- liste de révocation remplacée sur place à chaque changement : le KDC la relit, sans redémarrage.

Les contrôleurs reçoivent la politique chaque minute. Les deux contrôleurs doivent être à jour avant la
première ouverture de session par carte.

## Ordinateurs

### Windows

L'agent 0.8.0 ajoute l'autorité aux magasins **Racine** (`LocalMachine\Root`) et **NTAuth** de
l'ordinateur ; il ne retire que ce qu'il a ajouté. Windows lit aussi ces autorités dans l'annuaire : un
ordinateur joint sans l'agent les reçoit à la prochaine mise à jour des stratégies (`gpupdate`).

Windows reconnaît les cartes PIV avec son pilote intégré : rien à installer. À l'écran de connexion,
**Options de connexion** → carte à puce, puis le code PIN.

### Linux

L'agent 0.8.0 configure SSSD :

- autorité et liste de révocation dans `/etc/sssd/pki/` (relues à chaque connexion par `p11_child`) ;
- `pam_cert_auth = True` et une règle de correspondance : le certificat doit venir de l'autorité de LibreDS,
  et son UPN désigne le compte ;
- PAM : profil `libreds-smartcard` de `pam-auth-update` (Debian, Ubuntu) ou fonction `with-smartcard`
  d'`authselect` (RHEL et dérivés). Sans carte présente, le mot de passe est demandé comme avant.

Paquets à installer sur le poste (suggérés par `libreds-agent`) :

```sh
sudo apt install pcscd opensc-pkcs11
```

(`pcsc-lite` et `opensc` sous RHEL.) Une ouverture de session graphique ou en console avec la carte
insérée demande le code PIN.

## Enrôler une carte

L'enrôlement se fait avec `libreds-cli` sur un poste où la carte est branchée :

- Linux : paquet `libreds-cli` et le service `pcscd` (`sudo apt install libreds-cli pcscd`) ;
- Windows : `libreds-cli.exe`, à télécharger depuis Mon espace ; aucun pilote à installer.

`libreds-cli` parle à une carte PIV en PC/SC, sans OpenSC ni PKCS#11 (un token sans application PIV passe par son pilote : voir plus bas). Il faut un **code d'enrôlement** à usage
unique, valable 15 minutes, créé :

- par l'utilisateur dans **Mon espace → Cartes à puce → Enrôler une carte** (son code de double
  authentification est redemandé) ;
- ou par un administrateur (`smartcards.write`) depuis la fiche de l'utilisateur, section **Cartes à
  puce**, par exemple sur un poste d'enrôlement de l'équipe informatique.

Puis :

```sh
libreds-cli smartcard enroll --url https://console.entreprise.fr
```

Le code est demandé (ou passé par `--code`) ; avec plusieurs lecteurs, `--reader` en choisit un (partie de
son nom). L'adresse est retenue pour les commandes suivantes. `--ca-file` donne la CA de la console si le
système ne la reconnaît pas.

`libreds-cli` :

1. lit le numéro de la carte (numéro de série YubiKey, sinon l'identifiant CHUID, écrit s'il manque) ;
2. remplace la **clé de gestion** et le **PUK** d'usine par des valeurs aléatoires fournies par la console,
   qui les garde scellées et ne les affiche jamais ;
3. demande le **code PIN** à choisir : 6 à 8 caractères, ni le code d'usine, ni un seul caractère répété, ni
   une suite (`123456`, `987654`) ; il le pose avec le PUK ;
4. génère la clé RSA 2048 dans l'emplacement **9A** (authentification PIV), fait signer la demande de
   certificat par la carte (code PIN) et écrit le certificat émis sur la carte.

Un utilisateur peut avoir 5 cartes. Une carte déjà enrôlée pour un autre compte est refusée.

### Cartes prises en charge

Toute carte ou clé **PIV** qui permet de changer sa clé de gestion : YubiKey 5 (clé 3DES ou AES-192),
Nitrokey 3, Token2 PIV, cartes PIV génériques. Une carte qui refuse le changement de clé de gestion est
laissée intacte et l'enrôlement s'arrête : ses secrets d'usine, connus de tous, ne protégeraient pas la clé.

`libreds-cli smartcard status` montre le lecteur, le modèle, le numéro, les essais restants du code PIN et
le certificat présent.

### Carte aux secrets inconnus

Une carte déjà personnalisée (clé de gestion qui n'est ni celle d'usine ni celle que LibreDS a fournie)
est refusée sans consommer d'essai du PUK : `libreds-cli` demande de la réinitialiser. Pour une YubiKey :

```sh
ykman piv reset
```

(ou la remise à zéro PIV de l'outil du fabricant), puis relancer l'enrôlement. La réinitialisation efface
les clés et certificats PIV de la carte.

Un enrôlement interrompu (carte retirée, réseau coupé) se reprend avec un nouveau code : la console reprend
les secrets déjà posés sur cette carte.

### Tokens sans application PIV (0.8.1)

Une clé cryptographique USB d'entreprise (token) a souvent sa propre application et son logiciel : elle
ressemble à une clé USB, mais contient une puce de carte à puce, avec un code PIN. Quand la carte n'a pas
d'application PIV, `libreds-cli smartcard enroll` passe automatiquement par son pilote (`--token` force ce
mode, par exemple pour un token qui a aussi une application PIV gérée par son fabricant) :

- **Windows** : le pilote de carte installé (celui de Windows ou du logiciel du fabricant), par le fournisseur
  de stockage de clés des cartes à puce. Rien à ajouter.
- **Linux** et **macOS** : PKCS#11, par p11-kit (tous les modules enregistrés : OpenSC, bibliothèques des
  fabricants), sinon OpenSC. `--module` indique la bibliothèque du fabricant, par exemple
  `--module /usr/lib/libeTPkcs11.so`. Paquets : `sudo apt install pcscd opensc-pkcs11`.

Différences avec une clé PIV :

- LibreDS **ne touche pas au code d'administration** du token (« SO PIN » ou clé d'administration) : il reste
  à qui a fourni le token. Aucun secret du token n'est conservé par la console.
- Le **code PIN actuel** du token est demandé (PIN d'usine ou donné par le service informatique). S'il est
  trop facile à deviner (moins de 6 caractères, suite, PIN d'usine connu), il faut en choisir un nouveau :
  sous Linux, `libreds-cli` le change ; sous Windows, changez-le d'abord avec **Ctrl+Alt+Suppr → Modifier un
  mot de passe → carte à puce** (ou l'outil du fabricant), puis recommencez avec un nouveau code.
- Le nombre d'essais restants n'est pas toujours connu : `libreds-cli` s'arrête après deux codes PIN refusés,
  ou dès que le token signale son dernier essai.
- Un PIN bloqué se débloque avec l'outil du fabricant (code d'administration).
- La clé (RSA 2048) est créée à côté de celles déjà présentes, qui ne sont pas touchées ; seuls les anciens
  certificats et clés de LibreDS sont retirés au renouvellement.
- Le format des clés écrites dépend du pilote : enrôlez de préférence le token sur le système où il servira
  (Windows pour une session Windows), ou avec le logiciel du fabricant installé des deux côtés.

`libreds-cli smartcard status --token` montre le token, son numéro et le certificat LibreDS présent.

## Renouveler

Avant la fin du certificat, **Renouveler** (Mon espace, ou la fiche de l'utilisateur pour un administrateur)
donne un code de renouvellement. `libreds-cli smartcard enroll` demande alors le **code PIN actuel** (et
s'arrête quand il ne reste qu'un essai), génère une nouvelle clé et écrit le nouveau certificat. Le code PIN,
le PUK et la clé de gestion ne changent pas ; l'ancien certificat est révoqué. Un token est reconnu par son
numéro ou par le certificat LibreDS qu'il porte (Windows et Linux ne le numérotent pas de la même façon).

## Suspendre, révoquer

Page **Cartes à puce** ou fiche de l'utilisateur :

- **Suspendre** (raison libre) : la carte ne permet plus d'ouvrir une session ; **Rétablir** la réactive ;
- **Révoquer** (perdue ou volée, rendue ou retirée, départ) : définitif. La carte peut être enrôlée de
  nouveau, pour le même compte ou un autre, avec un nouveau certificat.

L'utilisateur peut déclarer lui-même une carte **perdue** depuis Mon espace.

Avec le compte :

- **désactivation** (départ compris) : les cartes actives sont suspendues (raison « compte désactivé ») ;
  à la réactivation du compte, un administrateur les rétablit ;
- **suppression** : toutes les cartes sont révoquées ;
- **réinitialisation du mot de passe** : sans effet sur les cartes.

Chaque suspension ou révocation produit une nouvelle **liste de révocation**, publiée dans l'annuaire et
envoyée aux contrôleurs et aux ordinateurs Linux dans la minute. La liste est aussi refaite chaque jour et
vaut 7 jours : un poste ou un contrôleur coupé de la console plus longtemps refuse les cartes jusqu'à la
liste suivante.

Windows garde en cache la liste qu'il a lue dans l'annuaire, jusqu'à sa date de mise à jour suivante. Après
une perte, pour un effet immédiat sur un poste Windows :

```bat
certutil -urlcache crl delete
```

Côté contrôleurs, le KDC applique la nouvelle liste dès qu'il la reçoit : une carte révoquée n'obtient plus
de ticket Kerberos, ce qui suffit pour les ouvertures de session en ligne.

## Audit

`smartcard.settings_update`, `smartcard.enrollment_create` (création d'un code), `smartcard.enrollment_begin`
(début de l'enrôlement par `libreds-cli`), `smartcard.issue` et `smartcard.renew`, `smartcard.suspend`,
`smartcard.resume`, `smartcard.revoke`, `smartcard.kdc_cert` (certificat d'un contrôleur). Jamais le PUK, la
clé de gestion ni le code PIN.

## Hors de la 0.8.1

Prévu dans les versions 0.8.x : déblocage du PIN en libre-service depuis Mon espace (avec le PUK scellé, clés
PIV seulement),
fichier `.p12` sur clé USB pour les usages secondaires, connexion SSO par certificat client, S/MIME, et VPN /
802.1X par certificat. FIDO2 et Windows Hello for Business exigent Entra ID : hors périmètre.
