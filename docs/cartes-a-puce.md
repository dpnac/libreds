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

Depuis la 0.8.6, un **fichier de certificat `.p12`** sur une clé USB de stockage peut servir aux usages
secondaires (connexion SSO, Wi-Fi / VPN, signature des e-mails), sans ouverture de session : voir
[Fichier .p12 sur clé USB](#fichier-p12-sur-clé-usb-086).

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
- Un PIN bloqué se débloque avec l'outil du fabricant (code d'administration) : LibreDS ne conserve aucun
  secret d'un token, le déblocage en libre-service (ci-dessous) ne s'applique qu'aux cartes PIV.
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

## Code PIN oublié ou bloqué (0.8.5)

Après trois codes PIN faux, une carte PIV se bloque. LibreDS conserve chiffré le PUK qu'il a posé à
l'enrôlement (jamais affiché) : la carte se débloque sans administrateur et sans réenrôlement, le certificat ne
change pas.

1. **Mon espace** → **Cartes à puce** → **Code PIN oublié ou bloqué** sur la carte : confirmer avec la double
   authentification (code TOTP ou code de secours). Un **code de déblocage** à usage unique (15 minutes)
   s'affiche. Sans double authentification, ou si le réglage **Déblocage du code PIN depuis Mon espace** est
   décoché (page **Cartes à puce**), un administrateur donne le code : **Débloquer le PIN** sur la fiche de
   l'utilisateur ou dans la liste des cartes (permission `smartcards.write` ; `admins.write` pour un compte
   privilégié). Un nouveau code annule les codes de déblocage non utilisés de la carte.
2. Sur le poste où la carte est insérée :

   ```bash
   libreds-cli smartcard unblock --url https://console.entreprise.lan
   ```

   `libreds-cli` demande le code de déblocage, vérifie que c'est bien la carte de ce code (une autre carte est
   refusée avant tout essai du PUK), fait choisir le **nouveau code PIN** (6 à 8 caractères, mêmes règles qu'à
   l'enrôlement ; il ne quitte pas le poste), débloque la carte avec le PUK, puis **remplace le PUK** par une
   nouvelle valeur aléatoire que la console conserve chiffrée.

Le nouveau PUK reste en attente côté console jusqu'à la confirmation de `libreds-cli`. Si la confirmation se
perd (réseau coupé), la carte fonctionne déjà ; le déblocage suivant essaie l'un puis l'autre PUK et remet la
console d'accord. Un **PUK bloqué** (trois PUK faux) ne laisse que la réinitialisation de la carte
(`ykman piv reset` pour une YubiKey) et un nouvel enrôlement.

## Fichier .p12 sur clé USB (0.8.6)

Pour qui n'a pas de carte, un **fichier de certificat** (PKCS#12, `.p12`) posé sur une clé USB de stockage
ordinaire sert aux **usages secondaires** : connexion à l'authentification unique, Wi-Fi / 802.1X / VPN
(EAP-TLS) et signature ou chiffrement des e-mails (S/MIME). Il **n'ouvre pas de session** Windows ou Linux.

C'est **moins sûr qu'une carte** : la clé privée est dans un fichier, qui peut être copié sans que l'on s'en
aperçoive, et son mot de passe peut alors être essayé sans limite (pas de blocage après trois essais). En
conséquence :

- les fichiers sont **désactivés par défaut** : page **Cartes à puce**, case **Fichier .p12 sur clé USB** ;
- le certificat ne porte **ni UPN, ni extension SID, ni l'usage « ouverture de session par carte à puce »** : le
  KDC (PKINIT) et SSSD le refusent, même importé dans un token ;
- à la **connexion SSO**, le fichier compte pour **un seul facteur** (`amr` `swk`) : le code de l'application
  d'authentification est ensuite demandé s'il est configuré, et son enregistrement est demandé si la double
  authentification est exigée ;
- validité d'**un an au plus**, quel que soit le réglage des cartes ;
- le fichier est protégé par un **mot de passe de 12 caractères au moins**, choisi sur le poste.

Création : **Enrôler une carte ou un fichier** dans Mon espace (ou **Code d'enrôlement** sur la fiche de
l'utilisateur), puis, dans le dossier de la clé USB :

```bash
libreds-cli smartcard enroll --url https://console.entreprise.lan --file certificat.p12
```

La clé (RSA 3072) est générée sur le poste ; seule la demande de signature est envoyée à la console. Le fichier
contient la clé, le certificat et l'autorité, chiffrés en AES-256 (PBES2, SHA-256). `--legacy` chiffre en
3DES / SHA-1 pour les systèmes qui ne lisent pas l'AES (Windows avant 10 1709, ancien macOS). Un fichier
existant n'est remplacé qu'avec `--force`.

Le certificat porte le nom affiché du compte et, si le compte a une adresse de messagerie, cette adresse (avec
l'usage « protection du courrier ») ; sans adresse, il ne sert pas au S/MIME. Dans la liste des cartes, il
apparaît comme **fichier .p12**, avec un numéro `p12-…` tiré de sa clé.

Utilisation :

- **Windows** : double-cliquer le fichier, magasin *Utilisateur actuel*, saisir le mot de passe (laisser la clé
  **non exportable**) ; Edge, Chrome, Outlook et le Wi-Fi (*Microsoft : carte à puce ou autre certificat*, *Utiliser
  un certificat sur cet ordinateur*) le trouvent ensuite. Firefox lit le magasin Windows par défaut.
- **Linux** : Firefox, *Paramètres → Vie privée et sécurité → Afficher les certificats → Vos certificats →
  Importer* ; NetworkManager : sécurité *TLS*, certificat utilisateur = le fichier `.p12` et son mot de passe.
- **macOS** : double-cliquer le fichier (trousseau *session*).
- **S/MIME** : les destinataires doivent faire confiance à l'autorité des cartes (déjà le cas sur les postes
  Windows et Linux joints par l'agent) ; ailleurs la signature apparaît comme non vérifiée.

**Renouveler** depuis Mon espace donne un code pour un nouveau fichier (nouvelle clé) : relancer la commande
avec `--force` pour remplacer l'ancien, qui cesse aussitôt de fonctionner. Un fichier perdu ou copié se
**révoque** (Mon espace : **Fichier perdu ou copié**). Il n'y a pas de code PIN à débloquer : un mot de passe
oublié se règle par un renouvellement.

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

## Connexion à l'authentification unique (0.8.3)

La carte ouvre aussi une session de l'**authentification unique** (applications OpenID Connect, Mon espace) :
sur la page de connexion, le bouton **« Se connecter avec une carte à puce »** apparaît dès que les cartes à
puce sont activées. Le navigateur propose le certificat de la carte, le système demande le code PIN, et la
session est ouverte sans mot de passe **ni code de l'application d'authentification** : la carte (quelque
chose que l'on possède, débloquée par ce que l'on sait) vaut double authentification (`amr` `sc`, `hwk`, `pin`,
`mfa`), même quand la double authentification est exigée.

Fonctionnement :

- la console ouvre un **second port HTTPS, 8444** (`http.certificate_listen` dans `/etc/libreds/libreds.yaml` :
  vide = 8444 sur l'adresse de `listen`, `off` = aucun). Seul ce port demande un certificat client, pour que la
  console et les applications ne le demandent jamais ; il ne sert que cette connexion. Le bouton y envoie le
  navigateur, qui revient ensuite à la page de connexion (même nom, port habituel) : le cookie de session est
  commun aux deux ports ;
- la poignée de main TLS prouve que le navigateur détient la clé de la carte ; la console vérifie ensuite que le
  certificat est le **certificat actuel d'une carte active** (ni suspendue, ni révoquée, ni remplacée par un
  renouvellement) de l'autorité des cartes, avec l'UPN du compte. Une suspension ou une révocation est donc
  prise en compte immédiatement, sans attendre la liste de révocation ;
- le compte doit être actif et ne pas être un compte de service ; un mot de passe temporaire ou expiré doit
  d'abord être changé (connexion par mot de passe) ;
- les refus sont limités par adresse, comme les mots de passe ; chaque connexion est dans le journal
  (`sso.sign_in`).

Ouvrir le port **TCP 8444** dans le pare-feu, comme le 443, sur le primaire et les réplicas, et sur un point
d'entrée public du SSO (redirection du 8444 aussi). Derrière un mandataire inverse qui termine le TLS, le
certificat n'arrive pas jusqu'à LibreDS : laisser `certificate_listen: off` (le bouton n'est pas affiché).

Sur un **réplica**, sa console reçoit la carte et transmet le certificat au primaire (en-tête
`X-LibreDS-Client-Certificate`, lu seulement depuis l'adresse d'un réplica). Le réplica ne connaît pas
l'autorité des cartes : il ne la nomme pas au navigateur, qui propose alors tous ses certificats.

### Navigateurs

- **Windows** (Edge, Chrome, Firefox) : le service de propagation des certificats copie le certificat de la
  carte branchée dans le magasin personnel de l'utilisateur ; le navigateur le propose, Windows demande le PIN.
  Rien à configurer sur un poste joint par l'agent (l'autorité y est déjà de confiance). Firefox lit le magasin
  Windows par défaut (`security.osclientcerts.autoload`).
- **Linux** : le navigateur doit charger le module PKCS#11 de la carte : OpenSC (`opensc-pkcs11.so`, paquet
  `opensc-pkcs11`) pour les clés PIV, le pilote du fabricant pour un token (`libeTPkcs11.so` de SafeNet
  Authentication Client…). Firefox : *Paramètres → Vie privée et sécurité → Périphériques de sécurité →
  Charger*, ou pour tous les utilisateurs une stratégie `/etc/firefox/policies/policies.json` :

  ```json
  { "policies": { "SecurityDevices": { "Add": { "Carte à puce": "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so" } } } }
  ```

  Chrome et Chromium (base NSS de l'utilisateur) :

  ```bash
  modutil -dbdir sql:$HOME/.pki/nssdb -add "Carte à puce" -libfile /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
  ```

Si aucun certificat n'est proposé (carte non branchée, module non chargé, choix annulé), la page de connexion
l'indique et le mot de passe reste possible.

## Audit

`smartcard.settings_update`, `smartcard.enrollment_create` (création d'un code), `smartcard.enrollment_begin`
(début de l'enrôlement par `libreds-cli`), `smartcard.issue` et `smartcard.renew`, `smartcard.suspend`,
`smartcard.resume`, `smartcard.revoke`, `smartcard.kdc_cert` (certificat d'un contrôleur),
`smartcard.unblock_create` (code de déblocage, `self` s'il vient de Mon espace), `smartcard.unblock_begin` et
`smartcard.unblock` (PIN débloqué, nouveau PUK confirmé). Jamais le PUK, la clé de gestion ni le code PIN.
Un fichier `.p12` suit les mêmes événements (`card_kind` `file`) ; son mot de passe ne quitte jamais le poste.

## Pas encore pris en charge

Le Wi-Fi, le 802.1X et le VPN par la carte ou le fichier `.p12` (EAP-TLS) sont décrits dans
[radius.md](radius.md#eap-tls--carte-à-puce-clé-piv-token-084). Pas encore : certificats d'ordinateurs pour
le 802.1X avant l'ouverture de session, chiffrement S/MIME par la carte (clé de chiffrement séparée, conservée
pour la récupération). FIDO2 et Windows Hello for Business exigent Entra ID : hors périmètre.
