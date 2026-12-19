# LibreDS 0.9.0 — notes de version

Deux pages de la console jusqu'ici grisées sont disponibles : **Journal des connexions** (Administration) et
**MFA & jetons** (Authentification). Rien de nouveau pour les contrôleurs, les agents ni `libreds-cli` ; pas de
migration de la base.

## Journal des connexions

Chaque tentative de connexion, réussie ou non, avec la méthode utilisée et la raison d'un échec :

- à la **console** (mot de passe, application TOTP, code de secours) ;
- au **SSO** et à Mon espace (mot de passe, TOTP, code de secours, Kerberos, carte à puce, fichier .p12) ;
- aux **applications** : chaque application servie par le SSO, et les accès refusés (compte hors des groupes
  autorisés de l'application, compte de service).

En tête de page : connexions réussies et échecs des dernières 24 h, et les **échecs répétés** (trois échecs ou
plus d'un même nom depuis une même adresse) avec un lien vers les essais. Filtres : résultat, source
(console, SSO, applications), période (24 h, 7 jours, 30 jours, tout), recherche par compte, adresse IP ou
application. L'adresse et le navigateur (« Firefox · Windows ») sont affichés pour chaque tentative.

Le journal est lu dans le journal d'audit : il garde les connexions aussi longtemps que lui. Il est accessible
avec la permission `audit.read` (administrateur global, helpdesk, lecture seule, administrateurs DNS, des
appareils et des applications).

Nouveau dans l'audit du SSO :

- `sso.sign_in` réussi indique les méthodes de la session (`methods` : `pwd`, `otp`, `recovery`, `wia`, `sc`,
  `swk`) ;
- un code de double authentification faux au SSO est tracé (`bad_code`), comme à la console ;
- `sso.app_access` : application donnée ou refusée à un utilisateur (`client_id`, nom de l'application, raison
  `app_not_allowed` ou `service_account`).

Les connexions SSO antérieures à la 0.9.0 apparaissent sans méthode.

## MFA & jetons

Le second facteur de chaque compte, les comptes **sans double authentification en tête** :

- utilisateurs de l'annuaire : application TOTP (la leur, ou celle de la console pour un administrateur lié),
  codes de secours restants, cartes à puce et tokens actifs, fichier .p12 (compté comme un seul facteur),
  verrouillage après des codes faux, dernière connexion au SSO ; les comptes de service et les comptes
  désactivés sont signalés et non comptés ;
- compteurs : utilisateurs avec et sans MFA, deux codes de secours ou moins, administrateurs sans TOTP ;
- la politique en vigueur (double authentification exigée ou non au SSO et à la console) ;
- **Réinitialiser** la double authentification d'un utilisateur (permission `users.mfa`, comme depuis la fiche
  de l'utilisateur) ;
- les comptes de la console (TOTP, codes de secours, compte de l'annuaire lié, dernière connexion), visibles
  avec la permission `admins.read`.

La page demande la permission `users.read`.

## API

- `GET /api/v1/sign-ins` (`audit.read`) : `source` (`console` | `sso` | `app`), `outcome`, `account_id`, `q`,
  `since`, `until`, `before`, `limit` ; la première page porte aussi `summary` (24 h).
- `GET /api/v1/mfa/overview` (`users.read`) : `users`, et `admins` avec `admins.read`.

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```

Les contrôleurs n'ont pas besoin d'être mis à jour.
