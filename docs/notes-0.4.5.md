# LibreDS 0.4.5 — notes de version

Un seul TOTP pour les administrateurs de la console qui se connectent au SSO.

## Changement

- Le compte de l'annuaire lié à un administrateur de la console utilise, pour le SSO, la double
  authentification de la console : même application d'authentification, mêmes codes de secours.
  Auparavant, le SSO demandait de configurer une seconde application d'authentification.
- Un code TOTP accepté par la console n'est plus accepté par le SSO, et inversement. Un code de
  secours utilisé au SSO est consommé pour la console.
- Mon espace indique « Application d'authentification de la console » et renvoie vers la console ;
  configurer une autre application ou renouveler les codes depuis Mon espace est refusé
  (`409 console_mfa`). La fiche de l'utilisateur (page **Utilisateurs**) affiche
  « Double authentification de la console ».
- L'API renvoie `mfa.console: true` pour ces comptes (`GET /account`, `GET /users/{id}/sso`).
- Si le compte d'administrateur est désactivé, ou n'a pas encore de TOTP, l'utilisateur retrouve sa
  propre double authentification du SSO.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur le contrôleur principal (et le réplica pour la console). Aucune migration. Une application
d'authentification déjà configurée pour le SSO par un administrateur n'est plus utilisée : vous pouvez
la supprimer du téléphone.
