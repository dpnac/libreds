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
4. Cochez **Activer le SSO** et enregistrez. L'état passe à « En service » quand Hydra répond.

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
  mais lisent les groupes, comme le fournisseur « OIDC (Generic) » de NetBird ;
- *Toujours (seulement les groupes autorisés)* : l'application ne reçoit que ceux de ses groupes
  autorisés dont l'utilisateur est membre (appartenance imbriquée comprise), jamais les autres groupes
  de l'annuaire (Domain Admins…). Exige au moins un groupe autorisé.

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
d'audit (`sso.sign_in`).

## Mon espace

`https://sso.entreprise.fr/compte` : chaque utilisateur y voit son profil et ses groupes, ouvre ses
applications, change son mot de passe, reconfigure son application d'authentification, renouvelle ses
codes de secours, crée ses mots de passe d'application (messagerie, CalDAV…) et ferme ses sessions.

## Comptes de service

Pour les scripts, agents et intégrations qui appellent l'**API LibreDS** sans utilisateur :
**+ Compte de service**, puis les **portées**, qui sont des permissions de l'API (`users.read`,
`users.write`, `dns.read`…). Le secret est affiché une seule fois.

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
- **Pas de groupes** dans l'application : choisissez *Toujours* dans « Groupes envoyés » si elle ne
  demande pas la portée `groups`, puis vérifiez avec l'aperçu du jeton.
- **Erreur de redirection** dans l'application : l'URL de redirection doit être identique à celle
  déclarée (schéma, nom, port, chemin).
- **Le navigateur avertit sur le certificat** : l'émetteur doit avoir un certificat reconnu (point
  d'entrée Let's Encrypt, ou CA interne installée sur les postes).

## Hors de cette version

SAML, mot de passe oublié par e-mail (envoi d'e-mails), passkeys (WebAuthn), personnalisation de la page
de connexion et provisionnement SCIM arriveront dans des versions suivantes.
