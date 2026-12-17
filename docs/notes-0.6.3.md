# LibreDS 0.6.3 — notes de version

Correctif de la page **Utilisateurs**.

## Corrections

- Le détail d'un utilisateur qui a une session SSO ouverte (Mon espace, applications) affichait
  « 500 Internal Error » : `GET /users/{id}/sso` renvoyait les sessions sans `app_names`, que la console lit.
  Les sessions y portent maintenant toujours `app_names` (comme dans Mon espace et dans l'OpenAPI), et la
  console tolère une liste absente.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur le contrôleur principal puis le réplica. Pas de migration. Recharger la console dans le navigateur.
