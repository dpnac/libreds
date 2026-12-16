# LibreDS 0.4.0 — notes de version

Authentification unique (SSO) : OpenID Connect / OAuth 2.0 avec Ory Hydra, et Mon espace pour les
utilisateurs de l'annuaire. Voir [docs/sso.md](sso.md).

## Nouveautés

- Nouveau paquet **`libreds-hydra`** : Ory Hydra 2.3.0 (binaire officiel, empreinte SHA-256 vérifiée à la
  construction), lancé par `libreds` sur le contrôleur principal, sur des sockets Unix, avec ses tables
  dans le schéma `hydra` de la base `libreds`. Aucun port ni service supplémentaire.
- Page **SSO & applications** :
  - réglages : adresse de l'émetteur, double authentification obligatoire, durée de session, état de Hydra ;
  - **applications** OIDC (web avec secret, navigateur/mobile avec PKCE) : URLs de redirection et de
    déconnexion multiples, adresse d'accueil, déconnexion *back-channel*, **groupes autorisés**, activation,
    secret affiché une seule fois et régénérable ;
  - **comptes de service** (client credentials) : leurs portées sont des permissions de l'API LibreDS, et
    leur jeton s'utilise en `Authorization: Bearer` sur l'API.
- Page de **connexion** des utilisateurs (`/connexion`) : mot de passe de l'annuaire (identifiant, UPN,
  e-mail, `identifiant@domaine`, `NETBIOS\identifiant`), code TOTP ou code de secours, changement d'un
  mot de passe temporaire ou expiré, configuration de l'application d'authentification à la première
  connexion. Les applications de l'organisation ne demandent pas de consentement ; l'accès est vérifié
  par groupe.
- **Mon espace** (`/compte`) : profil et groupes, applications, mot de passe, application
  d'authentification et codes de secours, mots de passe d'application, sessions (fermer une session ou
  toutes les autres).
- Page **Utilisateurs** : état de la double authentification et sessions SSO de chaque utilisateur,
  **Fermer les sessions**, **Réinitialiser la double authentification** ; le **départ** ferme aussi les
  sessions SSO et révoque les jetons des applications.
- Jetons : informations `sub` (GUID de l'annuaire), `name`, `given_name`, `family_name`,
  `preferred_username`, `upn`, `email`, `groups` ; `acr`/`amr` indiquent le second facteur.
- Nouveau rôle intégré **Administrateur des applications** (`sso.read`, `sso.write`) ; la permission
  `users.mfa` (rôle Helpdesk) réinitialise la double authentification des utilisateurs.
- Audit : `sso.settings`, `sso.client.*`, `sso.sign_in`, `sso.session.*`, `user.mfa.*`.

## API

- Administration : `GET|PUT /sso/settings`, `GET|POST /sso/clients`, `GET|PATCH|DELETE /sso/clients/{id}`,
  `POST /sso/clients/{id}/secret`, `GET /users/{id}/sso`, `DELETE /users/{id}/sso/sessions`,
  `DELETE /users/{id}/sso/mfa`.
- Connexion : `/sign-in…` ; Mon espace : `/account…` (session de l'utilisateur, cookie `libreds_sso`).
- `POST /users/{id}/offboard` accepte `revoke_sessions`.
- Toute route de l'API accepte un jeton de compte de service (`Authorization: Bearer`), limité à ses
  portées.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
sudo apt install libreds-hydra
```

Migration `0017` (réglages SSO, applications, sessions et seconds facteurs des utilisateurs). Le SSO
reste désactivé tant qu'il n'est pas activé dans la console. Créez d'abord le nom de l'émetteur dans
**Points d'entrée**, pointé vers le contrôleur principal. Rien à faire sur les réplicas, les serveurs et
les ordinateurs.

## Hors de cette version

SAML, mot de passe oublié par e-mail (envoi d'e-mails), passkeys (WebAuthn), personnalisation de la page
de connexion et provisionnement SCIM.
