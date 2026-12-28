# Authentification unique (SSO)

LibreDS sert l'authentification unique de vos applications web en **OpenID Connect** (OIDC) et
**OAuth 2.0** avec [Ory Hydra](https://github.com/ory/hydra) (Apache-2.0). Hydra émet les jetons ;
LibreDS fait le reste : page de connexion, mot de passe de l'annuaire (Samba AD), double
authentification, accès par groupe, sessions, et l'espace personnel des utilisateurs (**Mon espace**).

## Installation

```sh
sudo apt install libreds-hydra
```

Le paquet installe Hydra dans `/usr/lib/libreds-hydra/hydra` (version 2.3.0, binaire officiel vérifié par
son empreinte SHA-256). Il est recommandé par `libreds`, donc déjà présent sauf installation avec
`--no-install-recommends`. Hydra n'a ni service ni configuration à écrire : `libreds` le lance lui-même
sur le **contrôleur principal**, lui écrit sa configuration, le relance s'il s'arrête, et le fait écouter
sur des sockets Unix (`/var/lib/libreds/hydra/`) : aucun port supplémentaire. Ses tables sont dans le
schéma `hydra` de la base `libreds` (sauvegardées avec elle).

## Activation

Page **SSO & applications** de la console :

1. **Adresse de l'émetteur** : l'adresse HTTPS publique de la console principale, que les applications
   et les navigateurs utilisent, par exemple `https://sso.entreprise.fr`. Créez d'abord ce nom dans
   **Points d'entrée** (Let's Encrypt pour un nom public, CA interne pour un nom interne) et faites-le
   pointer vers le **contrôleur principal seulement** : les réplicas ne servent pas le SSO.
2. **Double authentification obligatoire** (par défaut) : un utilisateur sans application
   d'authentification la configure à sa première connexion.
3. **Durée de session** (8 h par défaut, de 1 à 720) : durée pendant laquelle l'utilisateur n'a pas à se
   reconnecter pour ouvrir une autre application.
4. **OU des comptes de service** (facultatif) : voir ci-dessous.
5. Cochez **Activer le SSO** et enregistrez. L'état passe à « En service » quand Hydra répond.

### Comptes de service

Les comptes techniques (sauvegarde, liaison LDAP d'une application, imprimantes, scanners…) n'ont
pas de personne derrière eux pour configurer une application d'authentification. Rangez-les dans une
OU dédiée, par exemple `OU=Comptes techniques,DC=entreprise,DC=lan`, et choisissez-la dans **OU des comptes de
service** (plusieurs OU possibles, sous-OU comprises) :

- ces comptes **ne se connectent jamais au SSO** (« Ce compte de service ne peut pas se connecter au
  SSO », seulement avec le bon mot de passe ; tracé `sso.sign_in`, raison `service_account`), ni par mot
  de passe ni par Kerberos ; ils ne sont donc **jamais invités à configurer la double authentification** ;
- ils gardent l'annuaire (liaison LDAP, Kerberos, ouverture de session selon vos règles) et les mots de
  passe d'application, créés par un administrateur depuis leur fiche ;
- leurs sessions SSO et les jetons des applications sont fermés quand l'OU est ajoutée et quand LibreDS
  déplace un compte dans l'OU. Un compte déplacé avec les outils AD (hors LibreDS) ne peut plus se
  connecter ni ouvrir d'application, mais une application qui détient déjà un jeton de
  rafraîchissement peut le renouveler jusqu'à son expiration (30 jours) : déplacez les comptes depuis
  LibreDS.

Ranger un compte dans cette OU lui retire l'accès au SSO sans rien lui donner : la double
authentification ne peut pas être contournée ainsi. `CN=Users` et `CN=Computers` ne peuvent pas être
choisis (ils contiennent tout le monde).

Les secrets de Hydra (signature des jetons, cookies) sont générés à l'activation et chiffrés avec la clé
maîtresse (`/var/lib/libreds/master.key`). Après un changement de l'adresse de l'émetteur, reconfigurez les applications : les jetons déjà émis
portent l'ancienne.

### Séparer le SSO de la console d'administration

Dans **Points d'entrée**, déclarez le nom de l'émetteur avec le service **SSO seulement** (colonne
« Service », modifiable à tout moment). Sur ce nom, LibreDS ne sert plus que :

- les pages de connexion (`/connexion…`) et **Mon espace** (`/compte`), et leur API (`/api/v1/sign-in…`,
  `/api/v1/account…`) ; l'adresse racine renvoie vers `/compte` ;
- les points de terminaison OpenID Connect (`/oauth2/…`, `/.well-known/…`, `/userinfo`) ;
- l'API d'administration **avec un jeton de compte de service** (`Authorization: Bearer`) : les routes
  réservées aux administrateurs connectés, limitées aux portées du compte.

La console d'administration, sa connexion (`/api/v1/auth/login`), l'assistant d'initialisation, la
spécification OpenAPI et les routes des agents et des compagnons répondent « introuvable » (404) sur ce
nom. Administrez depuis un autre nom, par exemple `console.entreprise.lan` (certificat de la CA interne),
ou l'adresse du contrôleur. Le changement s'applique en moins de 15 secondes sur le contrôleur
principal ; les réplicas le reçoivent avec les certificats (compagnon 0.4.1).

Points de terminaison (affichés dans la page) :

| | Adresse |
|---|---|
| Découverte | `https://sso.entreprise.fr/.well-known/openid-configuration` |
| Autorisation | `https://sso.entreprise.fr/oauth2/auth` |
| Jeton | `https://sso.entreprise.fr/oauth2/token` |
| Informations utilisateur | `https://sso.entreprise.fr/userinfo` |
| Clés publiques | `https://sso.entreprise.fr/.well-known/jwks.json` |
| Déconnexion | `https://sso.entreprise.fr/oauth2/sessions/logout` |

## Applications

**+ Nouvelle application**, puis le type :

- **Application web** (partie serveur) : flux *authorization code* avec secret client (PKCE accepté).
- **Application navigateur ou mobile** : client public sans secret, PKCE obligatoire.

Renseignez les **URLs de redirection** exactes (HTTPS, `http://localhost` accepté pour les essais), et
si besoin les URLs après déconnexion, l'adresse d'accueil (lien « Ouvrir » de Mon espace) et l'URL de
déconnexion *back-channel*. Le **Client ID** et le **secret** s'affichent à la création ; le secret
n'est plus jamais affiché (LibreDS n'en garde que les derniers caractères pour le reconnaître, Hydra
une empreinte). **Régénérer** en crée un nouveau et invalide l'ancien.

**Groupes autorisés** : sans groupe, tous les utilisateurs du domaine ; sinon, seuls les membres de ces
groupes de sécurité (appartenance imbriquée comprise). Un utilisateur refusé voit « Accès refusé ».
Désactiver une application refuse toute nouvelle connexion ; la supprimer révoque aussi ses jetons.

Portées et informations transmises à l'application :

| Portée | Informations |
|---|---|
| `openid` | `sub` : identifiant stable du compte (GUID de l'annuaire) |
| `profile` | `name`, `given_name`, `family_name`, `preferred_username` (identifiant), `upn` |
| `email` | `email`, `email_verified` |
| `groups` | `groups` : noms des groupes de l'utilisateur (voir « Groupes envoyés ») |
| `offline_access` | jeton de rafraîchissement (30 jours) |

**Groupes envoyés** (fiche de l'application) :

- *Si l'application demande la portée « groups »* (par défaut) : tous les groupes de l'utilisateur,
  seulement quand l'application demande `groups` ;
- *Toujours (tous les groupes)* : pour les applications qui ne demandent que `openid profile email`
  mais lisent les groupes, comme certains fournisseurs « OIDC générique » ;
- *Toujours (seulement les groupes autorisés)* : l'application ne reçoit que ceux de ses groupes
  autorisés dont l'utilisateur est membre (appartenance imbriquée comprise), jamais les autres groupes
  de l'annuaire (Domain Admins…). Exige au moins un groupe autorisé.

**Envoi du secret au point de jeton** (fiche d'une application web ou d'un compte de service) :
*En-tête HTTP Basic* (`client_secret_basic`, par défaut) ou *Corps de la requête*
(`client_secret_post`). Ne changez que si l'application ne sait pas utiliser l'en-tête : le journal
de LibreDS l'indique (voir « Dépannage »). Les équipements prévus pour Microsoft Entra ID (certains
pare-feu, par exemple) envoient souvent le secret dans le corps de la requête.

**Autoriser les jetons sans utilisateur (client credentials)** (fiche d'une application web,
désactivé par défaut) : l'application peut obtenir un jeton avec son seul identifiant et son secret.
Ces mêmes équipements testent souvent leur configuration ainsi. Le jeton ne contient aucun
utilisateur et n'ouvre pas l'API LibreDS (réservée aux comptes de service).

**Aperçu du jeton** (fiche de l'application) : saisissez un identifiant ou une adresse e-mail et les
portées, la console affiche les informations que l'application recevrait (jeton d'identité et
`/userinfo`), et si l'utilisateur peut s'y connecter. Rien n'est émis ni journalisé comme connexion.
Pratique pour vérifier l'émetteur, l'adresse e-mail ou les groupes avant de configurer l'application.

Jetons d'accès et d'identité : 1 h. `acr` vaut `2` et `amr` contient `mfa` quand l'utilisateur a
fourni un second facteur.

Exemple de configuration d'une application (variables courantes) :

```ini
OIDC_ISSUER=https://sso.entreprise.fr
OIDC_CLIENT_ID=<Client ID>
OIDC_CLIENT_SECRET=<secret>
OIDC_SCOPES=openid profile email groups
OIDC_REDIRECT_URI=https://wiki.entreprise.fr/oauth2/callback
```

## Connexion des utilisateurs

L'application envoie l'utilisateur sur la page de connexion de LibreDS (`/connexion`). Il saisit son
identifiant (ou `identifiant@domaine`, son adresse e-mail, `NETBIOS\identifiant`) et le mot de passe de
l'annuaire, puis selon le cas :

- un code de son application d'authentification ou un code de secours ;
- un nouveau mot de passe, si le sien est temporaire ou a expiré (appliqué dans l'annuaire) ;
- la configuration de l'application d'authentification (QR code) et ses 10 codes de secours, si la
  double authentification est obligatoire et pas encore configurée.

### Connexion Kerberos

Sur un ordinateur joint au domaine, l'utilisateur déjà connecté à sa session Windows ou Linux peut
se connecter **sans ressaisir son mot de passe** : la page de connexion propose « Utiliser la session
de cet ordinateur ». Après une première réussite, le navigateur le tente automatiquement aux visites
suivantes (et revient au formulaire en cas d'échec). La **double authentification reste demandée**
selon la politique du SSO : le ticket Kerberos remplace le mot de passe, pas le second facteur
(`amr` contient `wia`). Un mot de passe temporaire ou expiré doit être changé par le formulaire.

Activation, page **Applications (SSO)**, carte « Connexion Kerberos (ordinateurs du domaine) » :

1. **Activer la connexion Kerberos** : LibreDS crée dans l'annuaire le compte d'ordinateur
   `LIBREDS-SSO$` (description « compte géré par LibreDS »), avec le nom de service
   `HTTP/<nom du SSO>` (celui de l'émetteur, par exemple `HTTP/sso.entreprise.fr`), le chiffrement
   AES uniquement et un mot de passe aléatoire de 64 caractères, chiffré dans la base. Si un autre
   compte porte déjà ce nom de service, LibreDS refuse au lieu de le prendre.

   Depuis la 0.23.2, le compte porte aussi `HTTP/<nom>` pour **chaque autre nom du SSO** (points d'entrée
   de service « SSO », par exemple un nom « portail » en plus du nom de l'émetteur) : LibreDS les ajoute
   ou les retire dans la minute, sans changer la clé (audit `sso.kerberos.names`). Un nom déjà porté par
   un autre compte de l'annuaire est laissé de côté et signalé sur la carte (nouvel essai toutes les
   heures) : la connexion Kerberos ne fonctionne pas sous ce nom tant que l'autre compte le garde.
2. **Navigateurs** : `libreds-agent` (0.4.9 ou plus récent) ajoute les noms du SSO à la liste
   d'authentification intégrée d'Edge et de Chrome (Windows : stratégie `AuthServerAllowlist` ;
   Linux : `/etc/opt/chrome`, `/etc/chromium`, `/etc/opt/edge`) et à
   `network.negotiate-auth.trusted-uris` de Firefox sous Linux (seulement si
   `/etc/firefox/policies/policies.json` n'existe pas ou a été créé par l'agent). Les noms déjà
   présents sont gardés. Sur un poste sans agent, faites la même chose par GPO. Firefox sous Windows :
   stratégie `Authentication` → `SPNEGO` par GPO.
3. Chaque nom du SSO doit être un **enregistrement A** (ou AAAA) : avec un CNAME, le navigateur demande
   un ticket pour le nom final et le ticket est refusé.

**Renouveler la clé** change le mot de passe du compte ; les tickets émis avec l'ancienne clé restent
acceptés 12 h. **Mettre à jour le compte** apparaît si le nom du SSO a changé. **Désactiver** retire la
connexion Kerberos (le compte reste) ; **Supprimer le compte** l'efface de l'annuaire. LibreDS ne
modifie ni ne supprime jamais un compte qu'il n'a pas créé.

Les tickets NTLM (navigateur hors domaine, nom absent de la liste) sont refusés : l'utilisateur
retrouve le formulaire. Les tickets refusés sont limités par adresse ; les connexions Kerberos
réussies, et celles d'un compte désactivé, sont dans l'audit (`sso.sign_in`).
Permissions : `sso.read` pour voir l'état, `sso.write` pour le reste (audit `sso.kerberos.*`).

### Passkeys et passe d'accès temporaire (0.22.0)

Connexion sans mot de passe par passkey (aussi second facteur), et code à usage unique donné par un
administrateur pour configurer la double authentification : voir [passkeys.md](passkeys.md).

### Connexion par carte à puce (0.8.3)

Quand les [cartes à puce](cartes-a-puce.md) sont activées, la page de connexion propose **« Se connecter
avec une carte à puce »** : le navigateur présente le certificat de la carte sur le port 8444 de la console
(`http.certificate_listen`), l'utilisateur saisit son code PIN, et la session est ouverte sans mot de passe
ni code de l'application d'authentification (la carte vaut double authentification). Détails, pare-feu et
réglage des navigateurs : [cartes-a-puce.md](cartes-a-puce.md#connexion-à-lauthentification-unique-083).

### Administrateurs de la console

Un administrateur de la console a un compte lié dans l'annuaire (même identifiant, même mot de passe).
Pour le SSO, ce compte utilise la **double authentification de la console** : le même code de
l'application d'authentification, ou l'un des codes de secours de la console. Il n'y a rien à
configurer de plus ; Mon espace l'indique et renvoie vers la console pour changer d'application ou
renouveler les codes. Un code TOTP accepté par l'un n'est plus accepté par l'autre (protection
contre le rejeu commune), et un code de secours utilisé au SSO est consommé pour la console.
Si le compte d'administrateur est désactivé, ou n'a pas de TOTP, l'utilisateur de l'annuaire
retrouve sa propre double authentification.

Un compte désactivé ou expiré dans l'annuaire est refusé. Les échecs de mot de passe sont limités par
compte et par adresse, comme pour la console. Les connexions (réussies ou non) sont dans le journal
d'audit (`sso.sign_in`, avec les méthodes utilisées ; `sso.app_access` pour chaque application donnée ou
refusée) et dans la page **Journal des connexions** de la console. La page **MFA & jetons** liste les
utilisateurs sans double authentification.

## Mon espace

`https://sso.entreprise.fr/compte` : chaque utilisateur y voit son profil et ses groupes, ouvre ses
applications, change son mot de passe, reconfigure son application d'authentification, renouvelle ses
codes de secours, crée ses mots de passe d'application (messagerie, CalDAV…) et ferme ses sessions.

## Personnalisation

Page **Personnalisation** (permission `settings.write` pour modifier, `system.read` pour consulter) :
apparence des pages de connexion du SSO, de Mon espace, de la page de connexion de la console et de sa
barre latérale, avec un aperçu en direct.

- **Nom affiché** à côté du logo ; laissez-le vide si le logo contient déjà le nom.
- **Logo** : PNG, JPEG, WebP ou SVG, 256 Ko au plus. Un SVG contenant du script, des gestionnaires
  d'événements, des liens ou des ressources externes est refusé.
- **Couleur principale** des boutons et liens : son contraste avec le texte blanc doit atteindre 4,5:1
  (niveau AA du RGAA / WCAG), sinon elle est refusée.
- **Fond** des pages de connexion : une couleur et/ou une image (PNG, JPEG ou WebP, 2 Mo au plus).
- **Message d'accueil** au-dessus du formulaire, **texte d'aide** sous le formulaire du SSO (à la place
  de « Mot de passe oublié ? Contactez votre administrateur. »), **pied de page** et jusqu'à
  **4 liens** (`https://` ou `mailto:`) : support, mentions légales…

La personnalisation est publique (`GET /api/v1/branding`, servie aussi par un point d'entrée réservé
au SSO et par les réplicas) : n'y mettez rien de confidentiel. Chaque modification est tracée dans
l'audit (`branding.update`, images résumées par leur type, leur taille et leur empreinte).

## Comptes de service

Pour les scripts, agents et intégrations qui appellent l'**API LibreDS** sans utilisateur :
**+ Compte de service**, puis les **portées**, qui sont des permissions de l'API (`users.read`,
`users.write`, `dns.read`…). Le **Client ID** est le nom du compte précédé de `svc-` (`svc-synchro-rh`
pour « Synchro RH ») ; le secret est affiché une seule fois. Un Client ID ou un secret faux donne
`invalid_client` au point de jeton. Pour un script qui inscrit des serveurs, la portée `devices.enroll` suffit
(voir [serveurs-linux.md](serveurs-linux.md#inscription-par-un-script-ou-un-agent-ia)).

```sh
curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials \
  -d 'scope=users.read' https://sso.entreprise.fr/oauth2/token
curl -s -H "Authorization: Bearer $ACCESS_TOKEN" https://sso.entreprise.fr/api/v1/users
```

Les actions d'un compte de service sont tracées dans l'audit sous son nom. **Révoquer** le supprime et
invalide ses jetons.

## Administration des utilisateurs

Dans la fiche d'un utilisateur (page **Utilisateurs**) : état de sa double authentification, ses
sessions, **Fermer les sessions** (jetons des applications révoqués) et **Réinitialiser la double
authentification** (téléphone perdu : il la reconfigure à la connexion suivante). Pour un
administrateur de la console, la fiche indique « Double authentification de la console » : elle se
réinitialise depuis la page **Administrateurs**. Le **départ** d'un
utilisateur ferme aussi ses sessions SSO ; désactiver son compte bloque toute nouvelle connexion.

Permissions : `sso.read` et `sso.write` (rôle intégré « Administrateur des applications »), `users.password` pour fermer
les sessions d'un utilisateur, `users.mfa` pour réinitialiser sa double authentification.

## Dépannage

- **« Hydra non installé »** : `sudo apt install libreds-hydra`, puis rechargez la page.
- **« Hydra ne répond pas »** : `journalctl -u libreds` (lignes `component=sso`). Avec
  `signal: bad system call` (LibreDS 0.4.0 à 0.4.2), le filtre d'appels système de `libreds.service`
  arrête Hydra : passez en 0.4.3, ou vérifiez qu'aucune surcharge (`systemctl cat libreds`) ne remplace
  les lignes `SystemCallFilter` du paquet.
- **« issuer does not match »** dans l'application : saisissez l'adresse de l'émetteur exactement comme
  la console l'affiche, sans barre oblique finale (LibreDS 0.4.4 ou plus récent).
- **`invalid_client`** dans le journal de l'application (« failed to get token ») : le secret client
  qu'elle envoie n'est pas le bon. Vérifiez-le sans l'afficher, depuis le serveur de l'application :
  `read -rsp 'Secret : ' S; curl -s -u "<Client ID>:$S" -d grant_type=client_credentials https://sso.entreprise.fr/oauth2/token; unset S`
  répond `unauthorized_client` avec le bon secret (l'application n'a simplement pas droit à ce flux),
  `invalid_client` sinon. Après **Régénérer**, collez le nouveau secret dans l'application et
  redémarrez-la si elle garde sa configuration en mémoire.
- **Refus de l'application sans détail** (« Jeton ClientID ou ClientSecret invalide »…) :
  `journalctl -u libreds | grep 'SSO request refused'` donne la raison renvoyée par Hydra. Avec
  « … but method 'client_secret_post' was requested », choisissez *Corps de la requête* dans
  « Envoi du secret au point de jeton » ; avec `unauthorized_client`, l'application demande un flux
  qu'elle n'a pas le droit d'utiliser : avec « authorization grant 'client_credentials' », cochez
  « Autoriser les jetons sans utilisateur » si l'équipement teste ainsi sa configuration.
- **`consent_required`** (« Prompt 'none' was requested ») avec LibreDS 0.4.10 ou plus ancien :
  l'application demande une connexion silencieuse ; passez en 0.4.11, puis connectez-vous une fois
  normalement.
- **`login_required`** (« Prompt 'none' was requested, but no existing login session was found ») :
  l'application demande une connexion silencieuse alors que le navigateur n'a aucune session SSO.
  Depuis la 0.4.13, une session ouverte dans Mon espace ou par Kerberos suffit ; sinon c'est la réponse
  attendue, et l'application doit proposer une connexion normale. Après la mise à jour, une session
  ouverte avant compte dès que l'utilisateur rouvre Mon espace ou une page de connexion du SSO.
- **`invalid_state`** (« 'state' must be at least 8 characters ») : l'application envoie un paramètre
  `state` trop court, refusé par Hydra (minimum non réglable). Certains équipements le font seulement
  depuis leur bouton de test de configuration : essayez une vraie connexion.
- **« Le navigateur n'a pas transmis la session de cet ordinateur »** : le navigateur n'a envoyé aucun
  ticket. Vérifier que la page est ouverte sous l'un des noms de la carte Kerberos (noms de service), que
  ce nom figure dans `edge://policy` / `chrome://policy` (`AuthServerAllowlist`) après redémarrage du
  navigateur, et que la session Windows est une session du domaine (`whoami`, `klist`).
- **Connexion Kerberos refusée** (retour au formulaire) : sur le poste, `klist` doit montrer un ticket
  `HTTP/<nom du SSO>` après l'essai. Sans ticket : nom absent de la liste du navigateur (agent pas
  encore à jour, `chrome://policy`), ou nom du SSO en CNAME. Avec un ticket : comparez l'heure du
  poste et du serveur (5 minutes d'écart au plus).
- **Pas de groupes** dans l'application : choisissez *Toujours* dans « Groupes envoyés » si elle ne
  demande pas la portée `groups`, puis vérifiez avec l'aperçu du jeton.
- **Erreur de redirection** dans l'application : l'URL de redirection doit être identique à celle
  déclarée (schéma, nom, port, chemin).
- **Le navigateur avertit sur le certificat** : l'émetteur doit avoir un certificat reconnu (point
  d'entrée Let's Encrypt, ou CA interne installée sur les postes).

## Hors de cette version

Les applications SAML 2.0 sont décrites dans [sso-saml.md](sso-saml.md). Mot de passe oublié par e-mail (envoi d'e-mails), passkeys (WebAuthn), personnalisation de la page
de connexion et provisionnement SCIM arriveront dans des versions suivantes.
