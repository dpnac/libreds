# LibreDS 0.4.1 — notes de version

Séparation du SSO et de la console d'administration par nom d'hôte.

## Nouveautés

- Points d'entrée : nouveau service **SSO seulement**. Un nom déclaré ainsi ne sert que la connexion
  unique :
  - pages de connexion et **Mon espace**, avec leur API (`/sign-in…`, `/account…`) ; l'adresse racine
    renvoie vers `/compte` ;
  - points de terminaison OpenID Connect (`/oauth2/…`, `/.well-known/…`, `/userinfo`) ;
  - API d'administration avec un jeton de compte de service (`Authorization: Bearer`), dans la limite
    de ses portées.

  La console d'administration et le reste de l'API (connexion des administrateurs, assistant, OpenAPI,
  agents, compagnons) répondent « introuvable » sur ce nom.
- Le service d'un point d'entrée se change dans la liste, sans réémettre le certificat ; le changement
  est tracé dans l'audit (`endpoint.update`).
- La page **SSO & applications** rappelle de déclarer le nom de l'émetteur avec ce service.

## API

- `PATCH /api/v1/endpoints/{id}` `{"service": "…"}` (permission `settings.write`).
- `service` accepte `sso` (`console`, `sso`, `enroll`, `api`, `custom`). Les autres valeurs restent
  informatives.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Aucune migration. Avant de passer le nom de l'émetteur en **SSO seulement**, vérifiez que vous pouvez
administrer depuis un autre nom (par exemple `console.entreprise.lan` avec un certificat de la CA
interne, ou l'adresse du contrôleur). Sur les réplicas, la restriction suit les certificats installés
par le compagnon : mettez à jour `libreds-dc` (0.4.1) si un réplica sert ce nom.
