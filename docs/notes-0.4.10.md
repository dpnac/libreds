# LibreDS 0.4.10 — notes de version

Applications web autorisées à demander un jeton sans utilisateur, pour les équipements qui vérifient
leur identifiant et leur secret de cette façon.

## Nouveautés

- **Jetons sans utilisateur** (fiche d'une application web) : la case « Autoriser les jetons sans
  utilisateur (client credentials) » permet à l'application d'obtenir un jeton avec son seul
  identifiant et son secret. Certains équipements prévus pour Microsoft Entra ID (pare-feu, par
  exemple) testent leur configuration ainsi et refusent sinon l'identifiant ou le secret. Le jeton
  obtenu ne contient aucun utilisateur et n'ouvre pas l'API LibreDS (réservée aux comptes de
  service). Désactivé par défaut ; le changement est tracé dans l'audit (`sso.client.update`).

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur le contrôleur principal, puis sur le réplica. Migration `0022` (option désactivée pour les
applications existantes).
