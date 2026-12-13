# LibreDS

Console d'annuaire open source (DPNAC), façon Microsoft Entra ID, qui **pilote des briques existantes** :
Samba AD DC, Ory Hydra, step-ca, SSSD/realmd, NetBird. Voir [CLAUDE.md](CLAUDE.md) pour l'architecture
et la feuille de route.

## État : phase 1 (socle)

- Serveur Go `libreds` : API REST ([`internal/api/openapi.yaml`](internal/api/openapi.yaml), servie sur
  `/api/openapi.yaml`), console web embarquée, workers.
- PostgreSQL : migrations embarquées (verrou consultatif, sauvegarde `pg_dump` avant migration),
  file de tâches (`FOR UPDATE SKIP LOCKED`, reprises avec backoff, tâches périodiques).
- Audit immuable dans la même transaction que chaque changement (qui, quoi, quand, avant/après).
- Administrateurs : mot de passe argon2id, TOTP obligatoire (secret chiffré AES-256-GCM avec la clé
  maîtresse), codes de secours hachés, verrouillage après échecs, limitation de débit, sessions
  révocables par cookie `HttpOnly`/`SameSite=Strict`, rotation du jeton à chaque étape.
- RBAC : rôles intégrés (administrateur global, helpdesk, DNS, appareils, lecture seule), protection
  contre l'escalade de privilèges et contre la suppression du dernier administrateur global.
- Console SvelteKit : installation initiale, connexion + TOTP, rôles d'administration, journal d'audit,
  supervision, Mon espace ; les autres sections annoncent la phase qui les livre.
- Paquets `.deb`/`.rpm` (GoReleaser + nfpm), unité systemd durcie, CI.

## Installation (Debian 13)

```sh
sudo apt install libreds        # crée l'utilisateur, la base locale, migre et démarre le service
sudo libreds setup-token        # jeton à usage unique pour créer le premier administrateur
```

La console écoute sur `127.0.0.1:8080` (voir `/etc/libreds/libreds.yaml` : reverse proxy TLS ou
certificat, ou tunnel SSH `ssh -L 8080:127.0.0.1:8080 serveur`).

Récupération d'accès : `sudo libreds admin create|reset-password|reset-mfa -username NOM`.

À sauvegarder : la base `libreds` **et** `/var/lib/libreds/master.key` (sans elle, les secrets TOTP
sont illisibles).

## Développement

Prérequis : Go (voir `go.mod`), Node 22, PostgreSQL.

```sh
make web                     # construit la console (embarquée au prochain go build)
make build                   # bin/libreds, bin/libreds-agent
make test TEST_DATABASE_URL=postgres://libreds:libreds@127.0.0.1/libreds_test
make lint check              # golangci-lint, svelte-check
make snapshot                # paquets de test dans dist/ (goreleaser)
```

Serveur de dev : `LIBREDS_DATABASE_URL=postgres://… LIBREDS_DATA_DIR=./tmp bin/libreds serve --migrate`,
puis `npm --prefix web run dev` (proxy `/api` vers `127.0.0.1:8080`).

## Licence

© DPNAC. LibreDS est un logiciel libre distribué sous licence
[GNU Affero General Public License v3.0 ou ultérieure](LICENSE) (`AGPL-3.0-or-later`).
Toute personne qui met à disposition une version modifiée de LibreDS à travers un réseau doit
en proposer le code source à ses utilisateurs ; la console affiche un lien vers le code source.
