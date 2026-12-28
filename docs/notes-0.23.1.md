# LibreDS 0.23.1 — notes de version

**État des agents dans la page Ordinateurs** : la page dit clairement si l'agent de chaque ordinateur est à
la version de la console. Sans migration.

## Console

- **Ordinateurs** : nouvelle colonne **Agent** (version et état : **À jour**, **À mettre à jour**,
  **Mise à jour en cours**, **Mise à jour en échec**, **Plus récent** que la console) et compteur
  « N agents à mettre à jour » en tête du tableau.
- La colonne **État** devient **Règles** et la pastille **À jour** devient **Appliquées** : elle ne
  concernait que les règles (accès, sudo, DNS…), pas la version de l'agent.
- Agent antérieur à 0.23.0 (il ne sait pas se mettre à jour seul) : lien **Mettre à jour…** qui donne la
  commande à lancer une fois sur l'ordinateur (PowerShell en administrateur avec le MSI de la console et son
  empreinte SHA-256, ou `apt` sous Linux). Les agents plus récents passent par **Mises à jour › Agents des
  ordinateurs**.

## API

- `GET /agent-updates` renvoie aussi `windows` (`msi_url`, `msi_sha256`) quand la console sert
  l'installateur Windows.

## Mise à jour

Aucune action particulière : mettre à jour la console comme d'habitude. Documentation :
[ordinateurs-windows.md](ordinateurs-windows.md#mettre-à-jour-lagent),
[serveurs-linux.md](serveurs-linux.md#mettre-à-jour-lagent).
