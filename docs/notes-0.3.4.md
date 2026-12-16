# LibreDS 0.3.4 — notes de version

Points d'entrée internes : certificat de la CA interne ou auto-signé.

## Nouveautés

- Page **Points d'entrée** : chaque nom choisit son certificat.
  - **Let's Encrypt** (public, validation DNS-01), comme avant ;
  - **CA interne** : pour les noms internes (`intranet.entreprise.lan`, `console.entreprise.lan`…), signé
    par l'autorité interne de la console principale, celle que les ordinateurs inscrits reconnaissent.
    Valable 397 jours, renouvelé automatiquement 30 jours avant l'échéance. Ni compte ACME ni fournisseur
    DNS nécessaire. Disponible quand la console principale utilise le TLS automatique ;
  - **Auto-signé** : non reconnu par les navigateurs, pour les essais (valable un an).
- Comme les certificats Let's Encrypt, ils sont installés sur la console de chaque contrôleur par son
  compagnon ; la console présente celui du nom demandé par le navigateur.
- La liste indique le type de certificat de chaque nom ; l'audit (`endpoint.issue`) l'indique aussi.

## API

- `POST /api/v1/endpoints` accepte `issuer` : `acme` (défaut), `internal` ou `self`. Erreur
  `409 no_internal_ca` sans autorité interne.
- `GET /api/v1/endpoints` renvoie `issuer` pour chaque point d'entrée et `internal_ca`.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Migration `0016` (colonne `issuer`, `acme` pour les points d'entrée existants). Aucun changement sur les
contrôleurs ni les ordinateurs : les compagnons à jour (0.3.3) installent déjà ces certificats.

Pour un nom interne, ajoutez l'enregistrement DNS qui le fait pointer vers les contrôleurs (page **DNS**),
puis créez le point d'entrée avec le certificat **CA interne**.
