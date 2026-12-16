# LibreDS 0.4.4 — notes de version

Correction : l'émetteur publié par le SSO se terminait par une barre oblique.

## Correction

- Le document de découverte (`/.well-known/openid-configuration`) et les jetons annonçaient l'émetteur
  `https://sso.entreprise.fr/`, avec une barre oblique finale, alors que la console affiche
  `https://sso.entreprise.fr`. Les applications qui comparent l'émetteur caractère par caractère
  refusaient le fournisseur (« issuer does not match »).
- L'émetteur est désormais exactement l'adresse affichée dans la console, sans barre oblique finale,
  dans la découverte comme dans les jetons (`iss`).

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur le contrôleur principal. Hydra redémarre avec le nouvel émetteur. Une application déjà configurée
avec l'émetteur suivi d'une barre oblique doit être corrigée : saisissez l'adresse sans barre oblique
finale. Les utilisateurs déjà connectés à une application peuvent devoir se reconnecter.
