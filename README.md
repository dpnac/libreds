# LibreDS

Console d'annuaire open source (DPNAC), façon Microsoft Entra ID, qui **pilote des briques existantes** :
Samba AD DC, Ory Hydra, OpenSSH, FreeRADIUS, SSSD/realmd. Voir [CLAUDE.md](CLAUDE.md) pour l'architecture
et la feuille de route.

## État : 0.23.3 (socle, annuaire, serveurs Linux, ordinateurs Windows, SSO, LAPS, autorité SSH, RADIUS, TACACS+, cartes à puce, journal des connexions, vue MFA, envoi d'e-mails, politique de mots de passe et paramètres, sauvegardes, alias d'adresse, clés SSH des comptes, élévation temporaire, boîtes partagées, accès conditionnel, adhésion automatique, API & webhooks, corbeille, supervision et export GELF, sites et réplication, mises à jour depuis la console, applications SAML, conformité RGPD / NIS2, score de sécurité, passkeys et passe d'accès temporaire, mise à jour des agents)

Phases 1 et 2 de la feuille de route, points d'entrée publics, mots de passe d'application pour la
messagerie, et début de la phase 4 : serveurs Linux et ordinateurs Windows joints au domaine par
`libreds-agent`, règles d'accès et règles sudo ; phase 3 : authentification unique (OpenID Connect) et
Mon espace ; phase 5 : administrateurs locaux gérés ([LAPS](docs/laps.md)) ; [autorité SSH](docs/ssh.md) (certificats courts, `libreds-cli`) ; [Wi-Fi et VPN](docs/radius.md) (RADIUS / 802.1X par FreeRADIUS sur les contrôleurs, EAP-TLS par carte à puce) ; [équipements réseau](docs/tacacs.md) (TACACS+ sur les contrôleurs : privilège et commandes des administrateurs) ; [cartes à puce](docs/cartes-a-puce.md) (ouverture de session Windows et Linux avec une clé PIV ou un token, PKINIT ; connexion au SSO par la carte ; code PIN débloqué depuis Mon espace ; fichier .p12 sur clé USB pour les usages secondaires) ; journal des connexions (console, SSO, applications) et vue du second facteur de chaque compte ; serveur SMTP d'envoi des e-mails ; politique de mots de passe du domaine et politiques affinées par groupe, paramètres de l'organisation ; [sauvegardes](docs/sauvegarde.md) chiffrées et testées (base, configuration, annuaire ; dossier, SFTP, S3, SMB, WebDAV) ; [élévation temporaire](docs/elevation.md) (sudo ou Administrateurs pour quelques heures, après approbation) ; [accès conditionnel](docs/acces-conditionnel.md) (double authentification, carte à puce ou blocage au SSO selon le réseau, l'adresse ou le poste) ; [adhésion automatique](docs/adhesion-automatique.md) (membres des groupes tenus à jour selon les attributs et l'OU des comptes) ; [API & webhooks](docs/api-webhooks.md) (explorateur de l'API dans la console, événements de l'audit envoyés signés à vos outils) ; [corbeille](docs/corbeille.md) (utilisateurs, groupes et OU supprimés restaurables 180 jours avec leur SID, leurs attributs et leurs groupes) ; [supervision](docs/supervision.md) (alertes de santé, export vers Graylog en GELF de l'audit, des connexions, des tentatives, des mauvais jetons et de RADIUS / TACACS+) ; [sites et réplication](docs/sites.md) (sites, sous-réseaux et liens de site, état de la réplication, réplication forcée, transfert des rôles FSMO) ; [mises à jour](docs/mises-a-jour.md) depuis la console (serveur de la console puis contrôleurs, après une sauvegarde) ; [applications SAML 2.0](docs/sso-saml.md) (LibreDS fournisseur d'identité, déconnexion unique). Voir les notes de version [0.1.0](docs/notes-0.1.0.md),
[0.1.1](docs/notes-0.1.1.md) et [0.1.2](docs/notes-0.1.2.md) (corrections), [0.2.0](docs/notes-0.2.0.md),
[0.2.1](docs/notes-0.2.1.md), [0.3.0](docs/notes-0.3.0.md), [0.3.1](docs/notes-0.3.1.md),
[0.3.2](docs/notes-0.3.2.md), [0.3.3](docs/notes-0.3.3.md), [0.3.4](docs/notes-0.3.4.md),
[0.4.0](docs/notes-0.4.0.md), [0.4.1](docs/notes-0.4.1.md), [0.4.2](docs/notes-0.4.2.md),
[0.4.3](docs/notes-0.4.3.md), [0.4.4](docs/notes-0.4.4.md), [0.4.5](docs/notes-0.4.5.md), [0.4.6](docs/notes-0.4.6.md), [0.4.7](docs/notes-0.4.7.md), [0.4.8](docs/notes-0.4.8.md), [0.4.9](docs/notes-0.4.9.md), [0.4.10](docs/notes-0.4.10.md), [0.4.11](docs/notes-0.4.11.md), [0.4.12](docs/notes-0.4.12.md), [0.4.13](docs/notes-0.4.13.md), [0.5.0](docs/notes-0.5.0.md), [0.5.1](docs/notes-0.5.1.md), [0.5.2](docs/notes-0.5.2.md), [0.6.0](docs/notes-0.6.0.md), [0.6.1](docs/notes-0.6.1.md), [0.6.2](docs/notes-0.6.2.md), [0.6.3](docs/notes-0.6.3.md), [0.7.0](docs/notes-0.7.0.md), [0.7.1](docs/notes-0.7.1.md), [0.7.2](docs/notes-0.7.2.md), [0.7.3](docs/notes-0.7.3.md), [0.7.4](docs/notes-0.7.4.md), [0.7.5](docs/notes-0.7.5.md), [0.7.6](docs/notes-0.7.6.md), [0.8.0](docs/notes-0.8.0.md), [0.8.1](docs/notes-0.8.1.md), [0.8.2](docs/notes-0.8.2.md), [0.8.3](docs/notes-0.8.3.md), [0.8.4](docs/notes-0.8.4.md), [0.8.5](docs/notes-0.8.5.md), [0.8.6](docs/notes-0.8.6.md), [0.8.7](docs/notes-0.8.7.md), [0.9.0](docs/notes-0.9.0.md), [0.9.1](docs/notes-0.9.1.md), [0.9.2](docs/notes-0.9.2.md), [0.9.3](docs/notes-0.9.3.md), [0.10.0](docs/notes-0.10.0.md), [0.10.1](docs/notes-0.10.1.md), [0.10.2](docs/notes-0.10.2.md), [0.11.0](docs/notes-0.11.0.md), [0.11.1](docs/notes-0.11.1.md), [0.11.2](docs/notes-0.11.2.md), [0.11.3](docs/notes-0.11.3.md), [0.11.4](docs/notes-0.11.4.md), [0.12.0](docs/notes-0.12.0.md), [0.13.0](docs/notes-0.13.0.md), [0.13.1](docs/notes-0.13.1.md), [0.13.2](docs/notes-0.13.2.md) [0.14.0](docs/notes-0.14.0.md), [0.15.0](docs/notes-0.15.0.md), [0.15.1](docs/notes-0.15.1.md), [0.15.2](docs/notes-0.15.2.md) [0.16.0](docs/notes-0.16.0.md) [0.17.0](docs/notes-0.17.0.md), [0.18.0](docs/notes-0.18.0.md), [0.19.0](docs/notes-0.19.0.md), [0.20.0](docs/notes-0.20.0.md), [0.21.0](docs/notes-0.21.0.md), [0.22.0](docs/notes-0.22.0.md), [0.23.0](docs/notes-0.23.0.md), [0.23.1](docs/notes-0.23.1.md), [0.23.2](docs/notes-0.23.2.md) et [0.23.3](docs/notes-0.23.3.md),
et le [plan de recette](docs/recette-0.1.0.md) à dérouler avant la mise en service.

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
- Contrôleurs Samba AD : domaine créé par LibreDS, réplica joint depuis sa console, SYSVOL, santé et
  réplication (compagnon `libreds-dc`).
- Annuaire : utilisateurs, groupes, unités d'organisation, DNS, départ en un clic, modèles.
- Points d'entrée publics (Let's Encrypt DNS-01) ou internes (CA interne, auto-signé) et mots de passe
  d'application (IMAP, POP3, SMTP).
- Serveurs Linux : jonction au domaine par jeton (`libreds-agent join`, sans mot de passe
  d'administrateur), règles d'accès (HBAC) et sudo (avec ou sans mot de passe), noms courts.
- Ordinateurs Windows : installateur MSI servi par la console, jonction par jeton, groupes des règles
  sudo dans Administrateurs, groupes des règles d'accès autorisés à ouvrir une session.
- Authentification unique : applications OpenID Connect avec accès par groupe, comptes de service
  (client credentials) pour l'API, connexion avec le mot de passe de l'annuaire et double
  authentification, Mon espace pour les utilisateurs (Ory Hydra, paquet `libreds-hydra`) ; applications
  SAML 2.0 (LibreDS fournisseur d'identité, déconnexion unique).
- Autorité SSH : certificats d'utilisateur courts (Mon espace, `libreds-cli ssh login`) et certificats
  d'hôte des serveurs Linux, sans `authorized_keys` à distribuer.
- Wi-Fi d'entreprise, 802.1X filaire et VPN : FreeRADIUS installé et configuré sur les contrôleurs par
  `libreds-dc` (PEAP-MSCHAPv2, PAP, MS-CHAP contre l'annuaire), clients RADIUS à secret scellé, politiques
  par groupe avec VLAN, journal des authentifications.
- Cartes à puce : ouverture de session Windows et Linux avec une clé PIV ou un token (PKINIT du KDC Samba, SSSD),
  autorité intégrée publiée dans NTAuth, enrôlement par `libreds-cli` (clé générée sur la carte, PIN jamais
  transmis), suspension et révocation.
- Console SvelteKit : les sections des phases suivantes (appareils, politiques…) annoncent la
  phase qui les livre.
- Paquets `.deb`/`.rpm` (GoReleaser + nfpm), unité systemd durcie, CI.

## Installation (Debian 13)

Debian 13 (trixie) est la seule cible prise en charge : le dépôt APT ne publie que pour elle et les
tests portent sur elle. Les binaires (Go, statiques) et les commandes `samba-tool` utilisées
fonctionneraient sur Debian 12, mais Samba 4.17 de bookworm n'est plus maintenu par Samba (seulement
par les correctifs de sécurité Debian) et ce couple n'est pas testé : à éviter pour les contrôleurs.
Pour un serveur de messagerie Debian 12, le pont `libreds auth-check` (binaire statique) convient :
il a été testé avec Dovecot 2.3 (checkpassword et PAM), la version de bookworm.

Dépôt APT (canal `stable` ; `test` pour les versions candidates) :

```sh
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://libreds.dpnac.fr/key.asc | sudo tee /etc/apt/keyrings/libreds.asc > /dev/null
sudo tee /etc/apt/sources.list.d/libreds.sources > /dev/null <<'EOF'
Types: deb
URIs: https://libreds.dpnac.fr/apt
Suites: trixie
Components: stable
Signed-By: /etc/apt/keyrings/libreds.asc
EOF
sudo apt update
```

```sh
sudo apt install libreds        # crée l'utilisateur, la base locale, migre et démarre le service
sudo libreds setup-token        # jeton à usage unique pour créer le premier administrateur
```

`libreds-dc` (compagnon du contrôleur, avec Samba) est installé avec `libreds` (paquet recommandé) :
la machine devient le contrôleur principal à la fin de l'assistant. Sur une machine qui ne doit être
que console : `sudo apt install --no-install-recommends libreds`.

Pendant l'installation, le paquet `krb5-config` pose des questions Kerberos : indiquez le domaine AD
prévu en majuscules (`AD.ENTREPRISE.FR`) et laissez les serveurs vides. Peu importe la réponse :
`/etc/krb5.conf` est remplacé par celui de Samba à la création du domaine.

La console est servie en HTTPS sur le port 443 (`https://<serveur>`), avec un certificat émis par
l'autorité interne de LibreDS (`/var/lib/libreds/tls/ca.crt`, installée automatiquement par l'agent
sur les ordinateurs inscrits ; ailleurs, à importer dans les navigateurs pour supprimer l'avertissement), couvrant le nom et les adresses de la machine et renouvelé automatiquement.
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

Noms internes (`intranet.entreprise.lan`, `console.entreprise.lan`) : même page, certificat **CA interne**,
signé par l'autorité interne de la console principale que les ordinateurs inscrits reconnaissent (valable
397 jours, renouvelé seul, sans compte ACME ni fournisseur DNS) ; **auto-signé** pour les essais. Ces
certificats sont installés sur la console de chaque contrôleur comme ceux de Let's Encrypt. Faites pointer
le nom vers les contrôleurs qui doivent le servir (enregistrement A dans la zone AD, page **DNS**).

Samba n'est servi que sur l'adresse déclarée pour chaque contrôleur (plus la boucle locale) : choisissez
une adresse privée (réseau local, VPN). Au démarrage, Samba attend que cette adresse soit
présente (interface d'un VPN lancée après lui, par exemple). Les contrôleurs installés avant la 0.1.0-rc6
sont mis à jour par le compagnon dès sa mise à jour, et les enregistrements DNS de leurs autres adresses
sont supprimés.

Avec systemd-resolved (images cloud), le compagnon confie les noms du domaine à Samba par
`/etc/systemd/resolved.conf.d/libreds-dc.conf` et donne au DNS de Samba les serveurs amont pour les
noms extérieurs (`dns forwarder`). Sur les contrôleurs, seuls les membres de Domain Admins ouvrent une
session avec un compte du domaine (`require_membership_of` de pam_winbind), avec `/bin/bash` et un
dossier personnel créé à la première connexion. `sudo` suit les règles sudo de la console qui visent
« Tous les ordinateurs » (par défaut : Domain Admins, avec mot de passe ; case « Sans mot de passe »),
écrites par le compagnon dans `/etc/sudoers.d/libreds-dc` (comptes `NETBIOS\identifiant`).

La page Contrôleurs de domaine signale un Samba qui n'écoute pas sur l'adresse déclarée, et un autre
programme (le résolveur DNS d'un VPN, par exemple) qui occupe le port 53 de cette adresse.

Messagerie (IMAP, POP3, SMTP) : les mots de passe d'application LibreDS se branchent sur Dovecot et
Postfix avec `libreds auth-check` (PAM sous Dovecot 2.4, checkpassword sous Dovecot 2.3), sans jamais
envoyer à Samba un mot de passe d'application : voir [docs/messagerie.md](docs/messagerie.md).

Serveurs Linux membres du domaine : `sudo libreds-agent join --url … --token …` avec un jeton de la page
Ordinateurs ; qui s'y connecte et qui y utilise sudo se règle dans la console : voir
[docs/serveurs-linux.md](docs/serveurs-linux.md). Ordinateurs Windows : script PowerShell donné par la même page,
voir [docs/ordinateurs-windows.md](docs/ordinateurs-windows.md).

Authentification unique des applications web (OpenID Connect, OAuth 2.0) et Mon espace des
utilisateurs : `sudo apt install libreds-hydra`, puis page **SSO & applications** : voir
[docs/sso.md](docs/sso.md). Applications SAML 2.0 : [docs/sso-saml.md](docs/sso-saml.md). Connexion sans
mot de passe par passkey et passe d'accès temporaire : [docs/passkeys.md](docs/passkeys.md).

Scripts et intégrations : API REST décrite en OpenAPI (`/api/openapi.yaml`, `/api/openapi.json`), explorable
dans la page **API & webhooks**, avec un compte de service ; webhooks signés pour recevoir les événements
de l'audit : voir [docs/api-webhooks.md](docs/api-webhooks.md).

État de la sécurité (comptes, ordinateurs, infrastructure, exploitation), avec les corrections à faire :
page **Score de sécurité**, voir [docs/score-securite.md](docs/score-securite.md).

Récupération d'accès : `sudo libreds admin create|reset-password|reset-mfa -username NOM`.

À sauvegarder : la base `libreds` **et** `/var/lib/libreds/` (clé maîtresse `master.key`, autorité
interne) : sans la clé, les secrets TOTP sont illisibles. Sauvegarde quotidienne et restauration
testée : [docs/sauvegarde.md](docs/sauvegarde.md).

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
