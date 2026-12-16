# LibreDS

Console d'annuaire open source (DPNAC), façon Microsoft Entra ID, qui **pilote des briques existantes** :
Samba AD DC, Ory Hydra, step-ca, SSSD/realmd. Voir [CLAUDE.md](CLAUDE.md) pour l'architecture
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

La console est servie en HTTPS sur le port 443 (`https://<serveur>`), avec un certificat émis par
l'autorité interne de LibreDS (`/var/lib/libreds/tls/ca.crt`, à importer dans les navigateurs pour
supprimer l'avertissement), couvrant le nom et les adresses de la machine et renouvelé automatiquement.
Les contrôleurs reconnaissent cette autorité par son empreinte, incluse dans la commande d'enrôlement.
Pour un certificat existant : `http.tls.auto: false` et `cert_file`/`key_file` ; pour une console
locale seulement : `listen: 127.0.0.1:8080` puis tunnel SSH (`/etc/libreds/libreds.yaml`).

Second contrôleur (réplica) : installez le même paquet sur la seconde machine, ouvrez sa console et
choisissez « Rejoindre un domaine existant ». L'assistant affiche l'empreinte du certificat du principal,
à comparer avec celle de la page Contrôleurs de domaine du principal, puis demande un identifiant
d'administrateur, son mot de passe et un code de double authentification. Le réplica s'installe ensuite
tout seul ; sa console relaie l'API vers celle du principal (mêmes données, mêmes modifications) et
indique « serveur principal injoignable » quand celui-ci ne répond pas.

Nom public partagé par plusieurs serveurs (page **Points d'entrée**) : LibreDS demande à Let's Encrypt
un certificat pour un nom public (`portail.entreprise.fr`) avec la validation DNS-01, en publiant
l'enregistrement TXT `_acme-challenge` par l'API du fournisseur DNS qui héberge la zone : PowerDNS,
RFC 2136 (BIND, Knot… avec une clé TSIG), OVHcloud, Cloudflare ou Gandi, autant de fournisseurs que de
zones (le plus précis l'emporte), identifiants chiffrés en base. Une zone sans API se délègue par alias
(`_acme-challenge.portail.entreprise.fr. CNAME` vers un nom d'une zone gérée par API). Aucun port 80 à ouvrir, et le même nom peut pointer
(A/AAAA) vers le principal et les réplicas : le principal émet et renouvelle le certificat (30 jours
avant l'échéance), puis le compagnon de chaque contrôleur l'installe dans
`/var/lib/libreds/tls/public/` où la console le recharge seule. La console présente ce certificat aux
navigateurs qui demandent ce nom, et son certificat interne aux autres (adresse IP, noms internes) ainsi
qu'aux compagnons et réplicas, qui épinglent la CA interne. Indiquez ce nom dans `http.public_url` sur
chaque serveur. Une autre autorité ACME (step-ca…) : `acme.directory_url`.

Samba n'est servi que sur l'adresse déclarée pour chaque contrôleur (plus la boucle locale) : choisissez
une adresse privée (réseau local, VPN). Au démarrage, Samba attend que cette adresse soit
présente (interface d'un VPN lancée après lui, par exemple). Les contrôleurs installés avant la 0.1.0-rc6
sont mis à jour par le compagnon dès sa mise à jour, et les enregistrements DNS de leurs autres adresses
sont supprimés.

La page Contrôleurs de domaine signale un Samba qui n'écoute pas sur l'adresse déclarée, et un autre
programme (le résolveur DNS d'un VPN, par exemple) qui occupe le port 53 de cette adresse.

Messagerie (IMAP, POP3, SMTP) : les mots de passe d'application LibreDS se branchent sur Dovecot et
Postfix avec `libreds mail-auth` (PAM sous Dovecot 2.4, checkpassword sous Dovecot 2.3), sans jamais
envoyer à Samba un mot de passe d'application : voir [docs/messagerie.md](docs/messagerie.md).

Récupération d'accès : `sudo libreds admin create|reset-password|reset-mfa -username NOM`.

À sauvegarder : la base `libreds` **et** `/var/lib/libreds/master.key` (sans elle, les secrets TOTP
sont illisibles).

## Ressources machine

Valeurs indicatives par serveur (principal ou réplica), à ajuster selon l'usage réel. La mémoire vive
est la ressource qui compte : Samba AD et PostgreSQL en consomment l'essentiel.

| Service | Mémoire au repos |
|---|---|
| Samba AD (annuaire, Kerberos, DNS) | 400 à 700 Mo |
| PostgreSQL | 150 à 300 Mo (~100 Mo sur un réplica, dont la console relaie l'API vers le principal) |
| LibreDS (API, console, tâches) | 50 à 150 Mo |
| Hydra (SSO) | 50 à 100 Mo |
| step-ca (certificats, cartes à puce) | 30 à 60 Mo, sur le principal |
| FreeRADIUS (facultatif) | 30 à 80 Mo |
| Système (Debian, chrony, SSH, journald) | ~300 Mo |

| Taille du domaine | Par serveur | Disque |
|---|---|---|
| Jusqu'à ~100 comptes et ~150 postes | 2 vCPU, 4 Go de RAM, 2 Go de swap | 40 Go SSD |
| 100 à 1 000 comptes | 2 à 4 vCPU, 8 Go de RAM | 60 à 80 Go SSD |
| Au-delà de 1 000 comptes | 4 vCPU, 8 à 16 Go de RAM | 100 Go SSD ou plus |

2 Go de RAM avec du swap suffisent pour un essai, pas pour la production : les mises à jour de Samba
et les migrations de la base demandent de la marge.

- **Machine virtuelle complète** (KVM, VMware, Hyper-V…), pas un conteneur OpenVZ/LXC : Samba AD a
  besoin des attributs étendus et des ACL du système de fichiers.
- **Disque SSD** : Samba et PostgreSQL font beaucoup de petites écritures.
- **Processeur garanti** plutôt qu'en rafale (« burst ») : connexions Kerberos et signatures de
  certificats doivent répondre sans attendre.
- **Latence entre contrôleurs** : confortable sous 50 ms, acceptable jusqu'à ~150 ms ; quelques Go par
  mois de trafic suffisent pour un petit domaine.
- **Disque, ce qui grossit** : système et paquets ~5 Go ; annuaire et SYSVOL quelques centaines de Mo ;
  base PostgreSQL surtout par les journaux (audit, connexions), de l'ordre de 1 à 5 Go par an pour
  100 comptes ; sauvegardes locales 2 à 3 fois la base avant copie ailleurs ; journaux système à
  plafonner (`SystemMaxUse=1G` dans `/etc/systemd/journald.conf`).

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
