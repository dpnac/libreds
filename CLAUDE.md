# LibreDS — DPNAC

LibreDS (open source Directory Services) est une console moderne, façon Microsoft Entra ID,
qui **pilote des briques existantes** sans réimplémenter leurs protocoles :
Samba AD DC (annuaire, Kerberos, DNS, GPO), Ory Hydra (OIDC / OAuth 2.0), step-ca (PKI),
SSSD / realmd (postes Linux).
Le réseau entre sites et postes (VPN, overlay) n'est pas géré par LibreDS.

Maquette interactive de référence (toutes les pages et parcours) :
https://claude.ai/code/artifact/8f2966fd-bab9-4025-ab8f-6638375201ed

## Règles du projet

- **Aucune donnée personnelle** dans le code, les tests, les fixtures et la documentation :
  données fictives uniquement. Seuls l'organisation **DPNAC** et le nom de l'auteur peuvent figurer
  (propriété intellectuelle, mention d'auteur).
- Langue : interface en français (i18n prévue), code et commentaires en anglais.
- Licence : **AGPL-3.0-or-later** (fichier `LICENSE`). Toute dépendance ajoutée doit être compatible
  (MIT, BSD, Apache-2.0, MPL-2.0, LGPL, GPL-3.0, AGPL-3.0) ; le lien « Code source » de la console est conservé.
- Les briques sont **toujours** modifiées via l'API LibreDS (jamais à la main) ;
  une boucle de réconciliation détecte les dérives.
- Toute action d'administration est tracée dans l'audit (qui, quoi, quand, avant/après).

## Architecture

| Composant | Techno | Rôle |
|---|---|---|
| `cmd/libreds` | Go | API REST (OpenAPI), console web embarquée, workers, login/consent app pour Hydra |
| `web/` | SvelteKit 3 / Svelte 5 (build statique embarqué via `embed`) | Console admin + espace self-service |
| `cmd/libreds-agent` | Go | Agent poste Linux/Windows : enrôlement, inventaire, conformité, politiques, actions à distance |
| `cmd/libreds-dc` | Go | Compagnon des contrôleurs : santé, réplication, synchro SYSVOL |
| PostgreSQL | — | État LibreDS + **file de tâches** (pas de NATS : moins de dépendances) |
| Ory Hydra | reconditionné en `libreds-hydra` | Serveur OIDC/OAuth 2.0 ; LibreDS fournit login + consent + MFA |
| step-ca | Recommends | Certificats machines, LDAPS, points d'entrée internes |

Connecteurs derrière des interfaces Go (`UserProvider`, `GroupProvider`, `DNSProvider`,
`DeviceProvider`, `SSOProvider`, `PKIProvider`) pour rester interchangeables.

Accès Samba AD : LDAPS (go-ldap) + `samba-tool` pour ce que LDAP ne couvre pas
(provision, join, GPO, DNS si besoin). Règles sudo stockées en objets `sudoRole` (schéma sudo),
lues par SSSD (`sudo_provider = ad`).

## Packaging et distribution

- Paquets : `libreds`, `libreds-hydra`, `libreds-dc` (métapaquet → `samba-ad-dc`, `chrony`,
  `krb5-user`, `ldb-tools`, `rsync`), `libreds-agent` (.deb/.rpm/.msi), `libreds-archive-keyring`, `libreds-cli`.
- Cible : Debian 13 (trixie). Utilisateur système `libreds`, config `/etc/libreds/`,
  données `/var/lib/libreds/`, logs journald, unités `libreds*.service`.
- Build : GoReleaser + nfpm (`.goreleaser.yaml`). Release sur tag `vX.Y.Z` ;
  tag avec `-` (rc, beta) → canal `test`, sinon `stable`.
- Dépôt APT signé (sous-clé GPG, clé maîtresse hors ligne) publié par GitHub Actions
  dans le dépôt `libreds-apt`, servi par GitHub Pages sur **https://libreds.dpnac.fr/apt**.
- `postinst` : création utilisateur, base, migrations ; sauvegarde automatique avant migration.

## Fonctionnalités (voir la maquette)

Assistant d'initialisation (organisation, domaine AD + domaine mail public / suffixes UPN,
format d'identifiants, contrôleur principal + réplica, 1er admin + TOTP + codes de secours) ·
utilisateurs (DN, e-mail auto prenom.nom@, UPN, clés SSH, mots de passe d'application, sessions,
départ en un clic, import CSV + modèles) · groupes (sécurité / diffusion, imbrication, propriétaires,
usages) · OU · appareils (enrôlement par token, inventaire, actions à distance, LAPS +
clés BitLocker/LUKS, certificats machines auto) · adhésion automatique (règles attribut/opérateur/valeur) ·
partages & imprimantes · politiques (accès conditionnel, HBAC, sudo depuis l'AD, élévation temporaire
avec approbation, mots de passe) · SSO (clients OIDC/SAML, URLs multiples de redirection/déconnexion,
comptes de service client credentials) · points d'entrée (Let's Encrypt / CA interne / auto-signé) ·
SMTP · rôles d'administration délégués · journal des connexions · audit · supervision + export GELF ·
sauvegardes testées · API & webhooks signés · personnalisation de la page de connexion ·
self-service (mot de passe, mot de passe oublié par e-mail, TOTP, passkeys, sessions, élévation) ·
recherche Ctrl+K.

## Découpage proposé

1. **Socle** : squelette Go, config, PostgreSQL + migrations, file de tâches, audit, auth admin
   (mot de passe + TOTP), RBAC, OpenAPI, console vide, packaging + CI de release.
2. **Annuaire** : connecteur Samba AD (users, groupes, OU, DN, mots de passe), assistant d'init
   (provision DC1, join DC2, SYSVOL), DNS.
3. **SSO** : Hydra (login/consent dans LibreDS), clients OIDC, comptes de service, self-service.
4. **Appareils** : agent Linux puis Windows, enrôlement, inventaire, sudo AD, certificats.
5. **Sécurité avancée** : accès conditionnel, élévation temporaire, LAPS, passkeys, journal des connexions.
6. **Exploitation** : supervision, sauvegardes, webhooks, mises à jour depuis la console.

## Conventions

- Go : modules standards, `log/slog`, erreurs enveloppées, tests table-driven, `golangci-lint`.
- Secrets jamais en clair dans les logs ; les secrets affichés une seule fois (app passwords,
  secrets clients) ne sont stockés que hachés.
- Toute nouvelle route API : OpenAPI + test + entrée d'audit + contrôle RBAC.

## Repères de développement (phase 1)

- Paquets Go : `internal/config`, `internal/db` (migrations `migrations/NNNN_nom.sql`, jamais modifiées
  une fois publiées), `internal/tasks`, `internal/audit`, `internal/auth`, `internal/rbac`,
  `internal/secretbox`, `internal/api` (routes dans `routes()`, spec `openapi.yaml`).
- `TestOpenAPICoversRoutes` échoue si une route n'est pas dans l'OpenAPI (chemin, méthode,
  `x-permission`, `x-stages`) ou si une route connectée n'a pas de permission.
- Tests d'intégration : `LIBREDS_TEST_DATABASE_URL` (schéma jetable par test via `internal/testdb`).
- Points d'entrée (`internal/endpoints`, `internal/pubcert`) : ACME DNS-01 via l'API du fournisseur DNS
  qui héberge la zone (un pilote par type dans `dns_<type>.go`, déclaré dans `kinds` de `providers.go`,
  textes de la console dans `dnsKindTexts` de `web/src/lib/i18n.ts`) ;
  test réel contre Pebble avec `LIBREDS_TEST_PEBBLE`, `LIBREDS_TEST_PEBBLE_CA`, `LIBREDS_TEST_CHALLTESTSRV`.
  Les clients qui épinglent la CA interne annoncent l'ALPN `libreds-pinned` (`dcproto.PinnedALPN`).
- Audit : `audit.Record(ctx, tx, ...)` dans la transaction du changement ; jamais de secret dans
  `Before`/`After` (utiliser `AuditView()`).
- Console : SvelteKit 3 (config dans `vite.config.ts`, imports `#lib/...` avec extension `.ts`),
  textes en français dans `web/src/lib/i18n.ts`, codes d'erreur API traduits côté console.
- Commandes CLI de maintenance lancées en root : elles se relancent sous l'utilisateur `libreds`.
