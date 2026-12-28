# LibreDS 0.23.2 — notes de version

**Connexion Kerberos sous tous les noms du SSO** : la connexion « Utiliser la session de cet ordinateur »
fonctionne aussi sous les autres noms du SSO (points d'entrée de service « SSO », par exemple un nom
« portail »), pas seulement sous le nom de l'émetteur. Sans migration.

## Serveur

- Le compte `LIBREDS-SSO$` porte `HTTP/<nom>` pour le nom de l'émetteur et pour chaque point d'entrée de
  service « SSO ». LibreDS les ajoute ou les retire dans la minute, **sans changer la clé** (les tickets
  déjà obtenus restent valables). Audit `sso.kerberos.names`.
- Ces noms sont envoyés aux agents des ordinateurs, qui les autorisent dans Edge, Chrome, Chromium et
  Firefox (liste d'authentification intégrée), à la synchronisation suivante.
- Un nom déjà porté par un autre compte de l'annuaire est laissé de côté (nouvel essai toutes les heures)
  au lieu de faire échouer la configuration.
- Un changement du nom de l'émetteur est suivi de la même façon, sans passer par « Mettre à jour le
  compte ».

## Console

- Carte **Connexion Kerberos** (Applications SSO) : tous les noms de service du compte, ajouts en cours,
  et noms portés par un autre compte avec le nom de ce compte.

## API

- `GET /sso/kerberos` renvoie aussi `missing` et `taken`.

## Après la mise à jour

Rien à faire : les noms sont ajoutés dans la minute, puis les agents les transmettent aux navigateurs.
Fermer complètement le navigateur et le rouvrir sur les postes déjà ouverts. Documentation :
[sso.md](sso.md#connexion-kerberos).
