# LibreDS — DPNAC

LibreDS (open source Directory Services) est une console moderne, façon Microsoft Entra ID,
qui **pilote des briques existantes** sans réimplémenter leurs protocoles :
Samba AD DC (annuaire, Kerberos, DNS, GPO), Ory Hydra (OIDC / OAuth 2.0), step-ca (PKI), OpenSSH (autorité SSH intégrée),
FreeRADIUS (Wi-Fi / VPN 802.1X), SSSD / realmd (postes Linux).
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
| step-ca | Recommends | Certificats machines, LDAPS, points d'entrée internes (pas SSH ni cartes à puce : autorités intégrées) |
| FreeRADIUS | Recommends | RADIUS / 802.1X (PEAP-MSCHAPv2 contre l'AD, EAP-TLS avec les certificats machines) |

Connecteurs derrière des interfaces Go (`UserProvider`, `GroupProvider`, `DNSProvider`,
`DeviceProvider`, `SSOProvider`, `PKIProvider`, `ProvisioningTarget`) pour rester interchangeables.

Accès Samba AD : LDAPS (go-ldap) + `samba-tool` pour ce que LDAP ne couvre pas
(provision, join, GPO, DNS si besoin). Règles sudo écrites par l'agent dans `/etc/sudoers.d/libreds`
(SSSD en `sudo_provider = none` : jamais de `sudoRole` lu dans l'annuaire).

## Packaging et distribution

- Paquets : `libreds`, `libreds-hydra`, `libreds-dc` (métapaquet → `samba-ad-dc`, `chrony`,
  `krb5-user`, `ldb-tools`, `rsync`, `winbind` ; suggère `freeradius`), `libreds-agent` (.deb/.rpm/.msi), `libreds-archive-keyring`, `libreds-cli`.
- Cible : Debian 13 (trixie). Utilisateur système `libreds`, config `/etc/libreds/`,
  données `/var/lib/libreds/`, logs journald, unités `libreds*.service`.
- Build : GoReleaser + nfpm (`.goreleaser.yaml`). Release sur tag `vX.Y.Z` ;
  tag avec `-` (rc, beta) → canal `test`, sinon `stable`.
- Dépôt APT signé (sous-clé GPG, clé maîtresse hors ligne) publié par GitHub Actions
  dans le dépôt `libreds-apt`, servi par GitHub Pages sur **https://libreds.dpnac.fr/apt**.
- `postinst` : création utilisateur, base, migrations ; sauvegarde automatique avant migration.
  Tout paquet qui installe un service le redémarre après une mise à jour (`libreds-agent.postinst` :
  `systemctl try-restart`, arguments Debian `configure` et RPM `1`/`2`).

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
self-service (mot de passe, mot de passe oublié par e-mail, TOTP, passkeys, passe d'accès temporaire, sessions, élévation) ·
recherche Ctrl+K.

Modules retenus pour se rapprocher d'Entra ID / FreeIPA :

1. **Provisionnement SCIM** : SCIM 2.0 sortant vers les applications (création, mise à jour,
   désactivation, groupes ; mappage d'attributs, essai à blanc, journal par application) et
   entrant depuis le SIRH (CSV ou API SCIM) ; départ en un clic propagé aux applications.
2. **RADIUS / 802.1X** : FreeRADIUS piloté par LibreDS sur les contrôleurs ; clients RADIUS
   (bornes, commutateurs, VPN) avec secret partagé chiffré, accès par groupe, attribution de VLAN,
   PEAP-MSCHAPv2 contre l'AD puis EAP-TLS avec les certificats machines ; journal des authentifications.
   Choix retenus (0.7.0) : PEAP-MSCHAPv2 et PAP / MS-CHAP d'abord (EAP-TLS ensuite), FreeRADIUS sur les
   deux contrôleurs, certificat serveur signé par la CA interne (auto-signé sinon), MAB plus tard.
3. **Autorité SSH** (0.6.0) : certificats SSH courts (utilisateurs après connexion SSO, depuis Mon espace ou
   `libreds-cli ssh login`, hôtes signés via l'agent) par une **autorité intégrée** (Go, `x/crypto/ssh`, clés
   Ed25519 scellées avec la clé maîtresse, pas step-ca) ; principaux = nom du compte, accès décidé par HBAC ;
   en plus des `authorized_keys` et mots de passe, qui restent possibles.
4. **Cycle de vie et gouvernance** : arrivées, mutations et départs planifiés (dates de début et de fin,
   actions automatiques), revues d'accès périodiques par les propriétaires de groupes (rappels e-mail,
   retrait des accès non confirmés), demandes d'accès en libre-service avec approbation.
5. **Corbeille de l'annuaire** : objets supprimés (utilisateurs, groupes, OU) restaurables 180 jours
   avec leurs attributs et appartenances (objets supprimés de Samba réanimés + copie notée par LibreDS ;
   pas la corbeille AD optionnelle, que Samba ne sait pas restaurer).
6. **Passe d'accès temporaire** : code à usage unique et durée limitée (1 à 8 h), créé par un
   administrateur ou le cycle de vie, pour enregistrer une passkey ou la MFA sans mot de passe.
7. **Sites et topologie** : sites AD, sous-réseaux, liens de réplication entre contrôleurs (état,
   dernière réplication, erreurs, forcer une réplication), état de SYSVOL.
8. **Score de sécurité** : comptes inactifs ou sans MFA, appareils non conformes, comptes à privilèges,
   contrôleur unique… chaque point avec son impact et un lien vers la correction.
9. **Conformité RGPD / NIS2** : journal d'audit infalsifiable (chaîne d'empreintes vérifiable),
   durées de conservation par journal, demandes des personnes (export, effacement) avec échéance.
10. **Carte à puce / PKINIT** : ouverture de session Windows et Linux avec une clé USB ou une carte PIV ;
   paire de clés générée sur la carte, code PIN jamais transmis ; certificat de connexion (UPN,
   extension SID pour la liaison forte) émis par une autorité intégrée (pas step-ca) ; certificats KDC des contrôleurs et PKINIT
   du KDC Samba ; CA publiée dans NTAuth par l'agent ou une GPO ; CRL servie par les contrôleurs ;
   attribution, suspension, renouvellement, révocation (perte, départ en un clic) ; SSSD `p11_child`
   sous Linux. FIDO2 et Windows Hello for Business exigent Entra ID : hors périmètre.
   Choix retenus (prévu après l'autorité SSH et RADIUS, 0.8.0) : clés **PIV** (YubiKey 5, Nitrokey 3,
   Token2 PIV…) pour l'ouverture de session et **fichier .p12** sur clé USB de stockage pour les usages
   secondaires (signalé comme moins sûr : copiable, sans blocage) ; usages : session Windows, session Linux,
   connexion SSO par certificat client (mTLS), S/MIME et VPN / 802.1X. Déblocage en libre-service : depuis
   Mon espace (authentification forte), l'utilisateur choisit un nouveau PIN et l'agent du poste débloque la
   clé avec le PUK conservé scellé par LibreDS (jamais affiché), puis change le PUK ; tracé dans l'audit.

## Découpage proposé

1. **Socle** : squelette Go, config, PostgreSQL + migrations, file de tâches, audit, auth admin
   (mot de passe + TOTP), RBAC, OpenAPI, console vide, packaging + CI de release.
2. **Annuaire** : connecteur Samba AD (users, groupes, OU, DN, mots de passe), assistant d'init
   (provision DC1, join DC2, SYSVOL), DNS.
3. **SSO** : Hydra (login/consent dans LibreDS), clients OIDC, comptes de service, self-service,
   puis provisionnement SCIM (module 1).
4. **Appareils et accès** : agent Linux puis Windows, enrôlement, inventaire, sudo AD, certificats,
   autorité SSH (module 3), RADIUS / 802.1X (module 2).
5. **Sécurité avancée** : accès conditionnel, élévation temporaire, LAPS, passkeys, journal des connexions,
   passe d'accès temporaire (module 6), cartes à puce PKINIT (module 10), score de sécurité (module 8).
6. **Gouvernance** : cycle de vie, revues d'accès, demandes d'accès (module 4), conformité RGPD / NIS2 (module 9).
7. **Exploitation** : supervision, sites et topologie (module 7), corbeille (module 5), sauvegardes, webhooks,
   mises à jour depuis la console.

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
  Émetteur par point d'entrée (`issuer`, migration `0016`) : `acme`, `internal` (`endpoints.Service.InternalCA`,
  CA de la console principale, branchée dans `main.go` avec le TLS automatique) ou `self` (auto-signé) ;
  seuls les noms `acme` doivent être publics.
- Audit : `audit.Record(ctx, tx, ...)` dans la transaction du changement ; jamais de secret dans
  `Before`/`After` (utiliser `AuditView()`).
- Console : SvelteKit 3 (config dans `vite.config.ts`, imports `#lib/...` avec extension `.ts`),
  textes en français dans `web/src/lib/i18n.ts`, codes d'erreur API traduits côté console.
- Compagnon des contrôleurs (`internal/dcagent`) : la tâche `bind_address` répare aussi les contrôleurs
  déjà installés (adresse de Samba, `dns forwarder`, systemd-resolved, sessions Domain Admins). Pour une
  nouvelle réparation : migration `UPDATE domain_controllers SET samba_bound = false` **et**
  `dcproto.BindRevision` augmenté (la console attend un compagnon qui l'annonce).
- Commandes CLI de maintenance lancées en root : elles se relancent sous l'utilisateur `libreds`.
- Mots de passe d'application (`internal/apppass`, migration `0012`) : format `lds_app_<id 8>_<secret 24>`,
  jetons des clients d'authentification `lds_svc_…`, empreinte SHA-256 seulement. Un mot de passe `lds_app_`
  n'est **jamais** envoyé à Samba (pas de verrouillage AD) ; le mot de passe de l'annuaire n'est vérifié
  (bind LDAP) que si le client l'autorise. Vérification : `POST /api/v1/auth/check` (accès `authClient`,
  Bearer), toujours 200 ; seuls les `invalid_credentials` du mot de passe de l'annuaire comptent dans la
  limitation de débit (par compte + adresse, par adresse), jamais les mots de passe d'application.
  Création pour un compte privilégié (compte lié, groupes d'administration) : `admins.write`.
  `auth-check` renvoie le nom canonique du compte (`username = mail|login|upn`).
  Pont d'authentification : `libreds auth-check` (`cmd/libreds/authcheck.go`), PAM `pam_exec` (Dovecot 2.4,
  autres services PAM) ou checkpassword (Dovecot 2.3) ; service → usage par la clé `services`
  (défaut : messagerie) ; doc `docs/messagerie.md` ; le runtime Go exige `vsz_limit = 2G` côté Dovecot.
- Serveurs Linux (`internal/devices`, `internal/linuxagent`, `internal/agentproto`, migration `0015`) :
  jeton `lds_enr_…` → `POST /api/v1/agent/enroll` crée le compte d'ordinateur (`samba.CreateComputer`, mot de
  passe à usage unique) ; l'agent joint avec `adcli join --login-type=computer --stdin-password` (jamais le
  mot de passe en argument), puis `POST /agent/sync` (secret `lds_dev_…`) chaque minute renvoie la politique
  (`agentproto.Policy` : domaine et contrôleurs, noms courts, groupes de connexion, sudo) avec une révision ;
  l'agent réécrit ce qui diffère (fichiers commençant par `# Managed by libreds-agent`, original gardé en
  `.libreds-orig`, sudoers validé par `visudo -cf`). Règles HBAC/sudo par groupes (noms limités à lettres,
  chiffres, espaces, `. _ -`) ; aucune règle d'accès → `access_provider = deny`. Doc `docs/serveurs-linux.md`.
  Test réel : `LIBREDS_TEST_ADCLI=1` (adcli contre le DC de test, `dc1.<domaine>` dans `/etc/hosts`).
  Serveur derrière un VPN (0.8.2) : `HostsFile` (nom complet sur `127.0.1.1`, ligne `# libreds-agent`, à la jonction
  et à chaque synchronisation : sinon SSSD attend le DNS pour son propre nom et ne démarre plus, VPN coupé) ;
  `ResolvConf` garde le premier serveur d'origine (`resolv.conf.libreds-orig`) après deux contrôleurs, avec
  `options timeout:1 attempts:2`. Test réel : `LIBREDS_TEST_SSSD=1` (SSSD dans un espace de noms `unshare`, DNS muet).
  Agent commun `internal/agent` (inscription, synchro, état) + `agent.System` : `internal/linuxagent`,
  `internal/winagent` (Windows : `NetJoinDomain` non sécurisé avec le mot de passe à usage unique, NRPT,
  w32tm, sudo → Administrateurs, HBAC → `SeInteractiveLogonRight` par secedit + Utilisateurs du Bureau à
  distance ; seuls les membres ajoutés par l'agent sont retirés ; appels Windows derrière `Host`, testés
  hors Windows). CA interne de la console (TLS automatique) dans la politique (`trusted_cas`) : magasin de
  confiance du système (`libreds-*.crt` sous Linux, `LocalMachine\Root` sous Windows), l'agent ne retire que
  ce qu'il a ajouté. MSI construit par wixl (`packaging/windows`, hook post-build de goreleaser), livré dans
  le paquet `libreds`, servi par `GET /agent/windows.msi`. Doc `docs/ordinateurs-windows.md`.
  Contrôleurs : `POST /dc/policy` (règles sudo « Tous les ordinateurs ») appliqué chaque minute par le compagnon
  dans `/etc/sudoers.d/libreds-dc` (`%NETBIOS\\groupe\ nom`, noms winbind en minuscules, `visudo -cf`) ;
  pas de HBAC ni de noms courts sur les contrôleurs (pam_winbind `require_membership_of` Domain Admins).
- Console d'un réplica (TLS automatique) : le compagnon annonce les noms de `tls/console.crt`
  (`Facts.ConsoleNames`), le primaire signe avec sa CA (`selftls.Issue`, `dc.Service.SetConsoleIssuer`,
  noms filtrés par `allowedConsoleNames`) et l'ajoute au job `console_certs` (`Console`) ; le compagnon
  écrit `tls/primary.crt|key`, la console le sert aux navigateurs (jamais aux clients `libreds-pinned`).
- Supervision : nouvelles versions par `internal/updates` (index `Packages` du dépôt APT, canal selon la
  version, toutes les 6 h, `updates.check` dans la config), renvoyées dans `GET /system` (`update`) ;
  tâches en échec acquittées (`tasks.acknowledged_at`, migration `0019`, `POST /tasks/acknowledge`,
  permission `tasks.write`), non comptées dans `tasks.Stats`.
  Versions des contrôleurs : `Facts.Console` (paquet `libreds` de l'hôte, `dpkg-query`) et `Companion`, comparées
  à la console par `updates.Compare` (`version_state` de `GET /controllers` : `current` | `outdated` | `ahead`).
  Compagnon : une console injoignable (`*url.Error`) n'est signalée qu'après `policyGrace` (3 min).
- Connexion à la console : `login@<domaine AD|messagerie>` et `NETBIOS\login` désignent le compte `login`.
- Permissions impliquées (0.15.2) : `rbac.implied` (`devices.enroll` ← `devices.write`), lu par `Set.Has` ;
  `devices.enroll` = `POST`/`DELETE /devices/tokens` seulement (liste en `devices.read`), pour les comptes de service
  qui inscrivent des serveurs. Client ID d'un compte de service = `svc-` + nom mis en forme (`slug`) ; principal
  `svc:<id>` (`authenticateServiceAccount`), jamais en `actor_id` de l'audit (`uuid`) : nom seulement.
- Garde-fous d'autorisation (0.7.2) : portées d'un compte de service ⊆ permissions de l'appelant (`canGrantScopes`,
  `canManageClient`) ; réinitialisation / déverrouillage / MFA d'un compte intégré ou privilégié (`guardPrivileged` :
  compte lié, groupes de `privilegedGroups`, imbriqués compris) réservés à `admins.write`. `dirsvc` ferme les sessions
  SSO (`revokeSessions`) à la désactivation, la suppression et la réinitialisation ; `sso.SessionUser` refuse un compte
  inutilisable. Go fixé par `go` dans `go.mod` (CI et release via `go-version-file`) ; vérifier avec `govulncheck`.
  0.7.3 (migration `0028`) : codes MFA faux comptés par compte (`accounts.mfa_failures`, `user_mfa.failures`), jamais
  remis à zéro par le mot de passe ; `auth.MFAEndsSession` (5ᵉ faux → `401 too_many_codes`), `auth.MFALockout`
  (verrou doublé à chaque palier) ; limiteurs par `rateKey` (IPv6 /64) ; `controllers.secrets` (hors `Known`,
  global seulement) ; `allowedConsoleNames` refuse jokers, points d'entrée, noms de la console principale
  (`SetConsoleIssuer(f, reserved...)`) et `publicServiceLabels` ; `prompt=login`/`max_age` (`sso/reauth.go`,
  `409 reauth_required`, `DropSession`) ; dossier de l'agent Windows par `winagent.PrepareStateDir` (SDDL, mise à
  l'écart d'un dossier non administrateur) ; SYSVOL en TLS (`dcagent/sysvoltls.go` : rsyncd sur
  127.0.0.1:`SysvolLocalPort`, compagnon sur 873, preuves HMAC du secret sur l'exporteur TLS,
  `libreds-dc sysvol-connect` via `RSYNC_CONNECT_PROG`, bascule par `Facts.SysvolTLS` et `sysvol_tls`).
  Test réel : `LIBREDS_TEST_RSYNC=1`.
- Comptes de service (0.7.4, migration `0029`) : `sso_settings.service_ous` (GUID d'OU, pas `CN=Users`/`CN=Computers`) ;
  `sso.IsServiceAccount` (DN résolus par `serviceOUDNs`, cache 1 min) refuse la connexion SSO (mot de passe, Kerberos :
  `403 service_account` après vérification du secret, audit `service_account`), `SessionUser`, `advance` et `allowed`
  (applications, `prompt=none`) ; sessions fermées à l'ajout d'une OU (`revokeServiceOUs`) et au déplacement par
  `dirsvc.MoveUser` (`ServiceAccountRevoker`). Jamais de MFA demandée : ils ne passent jamais par le SSO.
- SSO (`internal/sso`, migration `0017`) : Hydra (paquet `libreds-hydra`, `packaging/hydra/fetch.sh` vérifie
  l'empreinte, `build-deb.sh` construit un .deb par architecture en hook de goreleaser) lancé par libreds sur
  le primaire (`sso.Runner`, sockets Unix dans `/var/lib/libreds/hydra`, schéma `hydra`), proxy des chemins
  publics (`/oauth2/`, `/.well-known/…`, `/userinfo`). LibreDS est la référence des clients (`sso_clients`,
  réconciliés dans Hydra) et répond aux demandes de connexion, consentement et déconnexion. Sessions des
  utilisateurs de l'annuaire : cookie `libreds_sso` (étapes `mfa`, `password`, `enroll`, `full`), routes
  `access: user` (`/sign-in…`, `/account…`). Pages de la console hors session d'administrateur : `/connexion…`
  et `/compte` (`isUserPage` dans `+layout.svelte`). Point d'entrée de service `sso` : le nom ne sert que le SSO
  (filtre `ssoAllowed` dans `internal/api/ssohost.go`, avant le relais d'un réplica) ; noms lus dans
  `endpoints` sur le primaire et dans les marqueurs `<nom>.sso` de `tls/public` (`pubcert`) partout.
  Comptes de service : jeton Bearer sur l'API, portées = permissions (`rbac.Known`).
  Admin lié (`accounts.directory_guid`, actif, TOTP) : le SSO utilise le TOTP et les codes de secours de la
  console (`auth.LinkedMFA`/`VerifyLinkedCode`, `sso.SetLinkedMFA`, `mfa.console`), rejeu commun ; son propre
  facteur SSO ne peut pas être configuré (`409 console_mfa`). Groupes envoyés par application
  (`sso_clients.groups_claim`, migration `0018` : `requested` | `always` | `allowed` = groupes autorisés seulement),
  appliqués dans `sso.Service.Claims` ; aperçu `GET /sso/clients/{id}/token-preview` (`PreviewToken`). Test réel : `LIBREDS_TEST_HYDRA` (binaire Hydra) avec la base et Samba de test.
  Méthode d'envoi du secret par client (`sso_clients.token_auth`, migration `0021` : `client_secret_basic` |
  `client_secret_post`, pas pour les applications navigateur) ; jetons sans utilisateur pour une application web
  (`sso_clients.client_credentials`, migration `0022`, grant `client_credentials` dans Hydra ; `AuthenticateToken`
  n'accepte que les comptes de service). Consentements mémorisés 30 jours (`consentRemember`) pour `prompt=none` ;
  Hydra repasse par `Consent` (skip), qui revérifie l'accès. `prompt=none` sans cookie `ory_hydra_session` mais avec une session
  LibreDS complète (cookie `libreds_sso`, `SameSite=Lax`) : `silentAuth` (`internal/api/ssosilent.go`) retire `none`
  et ajoute `libreds_silent=1` ; un refus d'accès d'une telle demande revient à l'application (`access_denied`). Hydra tourne en `log.level: info` ; ses lignes
  « access denied » sont relayées en avertissement « SSO request refused » (raison + chemin), le reste en debug.
  Connexion Kerberos (`internal/sso/kerberos.go`, migration `0020`, table `sso_kerberos` à une ligne) :
  compte d'ordinateur `LIBREDS-SSO$` (`samba.SetServiceAccount`, marqueur de description, jamais un compte
  étranger), clé dérivée avec le sel `host/<nom>.<domaine>@ROYAUME`, ancienne clé gardée 12 h ; `POST /sign-in/kerberos`
  (401 `negotiate` + `WWW-Authenticate`, NTLM refusé, `amr` `wia`, MFA selon `nextStage`) ; noms du SSO poussés aux
  agents (`Policy.IntegratedAuthHosts`, `agent.MergeAllowlist`) ; test réel avec le client gokrb5 contre le KDC de test.
  0.23.2 : principaux de tous les noms du SSO (émetteur + points d'entrée `sso`, `SetKerberosNames`) ; `SyncKerberosNames`
  (tâche `sso.kerberos.names` chaque minute sur le primaire) change seulement `servicePrincipalName`
  (`samba.SetServicePrincipals`, clé inchangée), audit `sso.kerberos.names` ; principal d'un autre compte
  (`directory.PrincipalTakenError`) laissé de côté 1 h (`taken` de `GET /sso/kerberos`).
- LAPS (`internal/devices/laps.go`, migration `0024`, table `device_laps`, réglages dans `device_settings`) :
  le serveur demande un changement dans `SyncResponse.LAPS` (nonce ; raisons `initial`, `age`, `read`, `manual`,
  nouvel essai 1 h après un échec) si la plateforme est activée et que l'agent annonce `Facts.Features` `laps`.
  L'agent (`internal/agent/laps.go`) tire le mot de passe, l'écrit dans `State.LAPSPending` **avant** de
  l'appliquer, le renvoie dans `SyncRequest.LAPS` jusqu'au `LAPSAck` puis l'oublie. Application :
  `agent.AdminPasswordSetter` (`linuxagent` : `chpasswd` sur l'entrée standard ; `winagent` :
  `Host.SetBuiltinAdminPassword`, RID 500 par `NetUserEnum`/`NetUserSetInfo`). Stockage scellé
  (`Box.Seal`, données associées `laps:<id>`), précédent gardé ; affichage et renouvellement : permission
  `devices.secrets` ; seul le premier affichage depuis le changement compte pour `laps_after_read_hours`.
  Logique côté machine partagée dans `internal/lapsclient` (agent et compagnon). Contrôleurs (migration `0025`,
  table `controller_laps` avec `supported`, réglage `laps_controllers`) : root de l'hôte changé par `libreds-dc`
  via `POST /dc/policy` (`dcproto.PolicyRequest`, sans corps avant 0.5.2) ; `lapsKind` (`deviceLAPS`,
  `controllerLAPS`) choisit table, cible et préfixe d'audit (`device.` / `dc.`).
- Autorité SSH (`internal/sshca`, migration `0026`, tables `ssh_settings` à une ligne, `ssh_ca_keys`,
  `ssh_device_requests`) : clés Ed25519 utilisateurs / hôtes scellées (`Box.Seal`, données associées `ssh-ca:<kind>`),
  créées à la première activation. Certificat d'utilisateur : principaux `login` et `login@domaine AD` (minuscules),
  KeyId `libreds:<login>:<série>`, validité `user_validity_hours` (1–24, 12), refus de `root` ; audit `ssh.user_cert`
  sans le certificat. Validation de `libreds-cli` façon RFC 8628 (`POST /ssh/device` → `device_code` `lds_ssh_…` haché
  + `user_code` XXXX-XXXX, 10 min ; approbation `/compte/ssh?code=` ; `POST /ssh/device/token` donne le certificat une
  fois). Serveurs : `Policy.SSH` (clés de la CA utilisateurs), `SyncRequest.SSHHost` → `SyncResponse.SSHHostCertificate`
  (90 jours, renouvelé à 30 jours ou si clé/noms/CA changent, audit `ssh.host_cert`) ; `linuxagent/ssh.go` écrit
  `/etc/ssh/sshd_config.d/libreds.conf`, valide par `sshd -t`, recharge ssh ; `libreds-agent ssh-principals %u`
  (lancé en `nobody`) ne renvoie rien pour un compte de `/etc/passwd`. Client : `internal/sshcli` + `cmd/libreds-cli`
  (ssh-agent ou fichiers, `known-hosts` ; 0.6.1 : navigateur ouvert, `login --if-needed` selon `AgentCertUntil` /
  `FileCertUntil`, `ssh autostart` par fichiers `platform_<os>.go`, refus sous sudo ; 0.6.2 : `libreds-cli-windows-amd64.exe` copié
  par `packaging/windows/copy-cli.sh` dans le paquet `libreds`, servi à Mon espace par `GET /account/ssh/cli/windows`). Test réel : `LIBREDS_TEST_SSHD=1` (+ `_USER` compte NSS hors
  `/etc/passwd`, `_LOCAL` compte local) lance `sshd` d'OpenSSH. Doc `docs/ssh.md`.
- RADIUS (`internal/radius`, migration `0027`, tables `radius_settings`, `radius_clients`, `radius_rules`,
  `radius_events`, `radius_controllers`) : clients IPv4 (adresse ou CIDR) à secret scellé (`Box.Seal`, données
  associées `radius-client:<id>`, affiché une fois, `secret_hint`) ; politiques ordonnées (groupes validés contre
  l'annuaire, développés en membres actifs, « Domain Users » = tous ; clients vides = tous ; VLAN). `radius.Sync`,
  appelé par `POST /dc/policy`, renvoie `dcproto.Policy.RADIUS` seulement si le compagnon annonce la fonction
  `radius` ; il enregistre `PolicyRequest.RADIUS` (état, événements, demande de certificat signée par
  `selftls.Sign` au nom `radius.<domaine>` + FQDN, renouvelée à 30 jours). Compagnon (`internal/dcagent/radius.go`,
  `radiusauth.go`, `ntlm.go`) : installe `freeradius`, `ntlm auth = mschapv2-and-ntlmv2-only` dans `smb.conf`,
  écrit `mods|sites-available/libreds` (liens Debian `eap`, `default`, `inner-tunnel` retirés et notés dans
  `State.RADIUSRemoved`), `freeradius -XC` puis retour arrière si erreur. FreeRADIUS appelle `libreds-dc
  radius-helper` (socket `/run/libreds-dc/radius.sock`, 0660 `freerad`) ; mots de passe vérifiés par `ntlm_auth`
  (PAP converti en réponse NTLM ; MSCHAPv2 seulement dans PEAP : instance `libreds_inner_eap`), première politique correspondante → attributs VLAN ; événements bufferisés
  (1000) et acquittés. Le compagnon tourne en `UMask=0077` : dossiers lus par `freerad` réparés par `radiusDirs`
  (`libreds` 0750 root:freerad, dossier du socket 0755, socket rechowné après l'installation). Test réel : `LIBREDS_TEST_FREERADIUS=1` + `LIBREDS_TEST_SAMBA_CONF` (radclient, eapol_test).
  Doc `docs/radius.md`.
- TACACS+ (0.7.5, migration `0030`, tables `tacacs_settings`, `tacacs_devices`, `tacacs_rules`, `tacacs_events`,
  `tacacs_controllers`) : code serveur dans `internal/radius/tacacs.go` (réutilise annuaire, secrets scellés avec
  données associées `tacacs-device:<id>`, permissions `devices.read` / `policies.write`, audit `tacacs.*`) ; équipements
  IPv4/IPv6 (adresse ou CIDR), règles ordonnées (groupes, équipements, `privilege` 0–15, `allow_commands` /
  `deny_commands`, motifs `dcproto.TACACSCommandAllowed` : mots en tête, `mot*` préfixe, `*` un mot, interdits d'abord).
  `radius.SyncTACACS` envoie `dcproto.Policy.TACACS` si le compagnon annonce `tacacs`. Compagnon
  (`internal/dcagent/tacacs.go`) : serveur Go `tacquito` (MIT) sur TCP 49 (`tacacsAddr`), équipement choisi par le
  préfixe le plus précis de l'adresse du pair, paquets `UnencryptedFlag` refusés (tacquito les accepte hors TLS),
  PAP/ASCII via `ntlmCheck` puis première règle (sans règle : refus), `enable` limité au niveau de la règle,
  `service=shell` → `priv-lvl`, commandes vérifiées, comptabilité journalisée ; politique relue à chaque requête,
  gardée dans `tacacs.json` (0600) et reprise au démarrage (`resumeTACACS`) ; arrêt qui ferme les connexions.
  Test réel : `LIBREDS_TEST_SAMBA_CONF` + `LIBREDS_TEST_SAMBA_DOMAIN`. Console : onglet TACACS+ de la page RADIUS
  (`web/src/routes/radius/Tacacs.svelte`, `#tacacs`). Doc `docs/tacacs.md`.
- Durcissements 0.7.6 (migrations `0031`–`0033`) : connexion à la console limitée par nom saisi + adresse
  (`internal/auth/throttle.go`, tables `login_throttle` / `login_failures`, délai 1 s → 1 min, `max_failures` →
  blocage de la source, `WideMaxFailures` = 50/h toutes sources ; `429 login_throttled` + `Retry-After` ;
  `SetPassword` lève les blocages ; tests : `env.unthrottle()`). SSO : déconnexion sans `id_token_hint` confirmée
  (`409 logout_confirmation_required`), remplacement du TOTP / codes de secours avec `current_code`
  (`422 invalid_current_code`), nouveau secret de session à chaque étape (`sendRotatedCookie`). Autorité SSH :
  extensions réglables (`ssh_settings.permit_*`, `sshca.Permit`), certificats émis dans `ssh_user_certs`,
  révoqués par `dirsvc` (`SetCertificateRevoker`) à la désactivation, suppression, réinitialisation ;
  `Policy.SSH.RevokedSerials` → KRL (`internal/sshkrl`) dans `/etc/ssh/libreds_revoked.krl` + `RevokedKeys`.
  RADIUS : `radius_clients.require_message_authenticator` (BlastRADIUS : `yes` sinon `auto`, `limit_proxy_state =
  yes`), secrets sans `$`. Compagnon : fichiers de FreeRADIUS par `dcagent/safefile.go` (sans suivre de lien),
  mot de passe d'`Administrator` posé par l'entrée standard (`InputRunner`). `secretbox` refuse une `master.key`
  non ordinaire, lisible par groupe/autres ou d'un autre propriétaire. URL de la console en `http` : boucle locale
  seulement (`dcproto.ConsoleURL`) ; `api_url` d'un fournisseur DNS en `https` (`Field.Destination`, clé ressaisie).
- Cartes à puce (0.8.0, migration `0034`, tables `smartcard_settings` à une ligne, `smartcards`, `smartcard_enrollments`,
  `smartcard_revoked`, `smartcard_kdc`) : `internal/smartcard` (autorité RSA 3072 scellée, données associées
  `smartcard-ca` ; certificats de connexion UPN + extension SID + CDP LDAP ; certificats KDC ; CRL 7 jours refaite chaque
  jour ou à chaque révocation ; `Publish` écrit racine, NTAuth, AIA et CDP dans l'annuaire ; `Sync` →
  `dcproto.Policy.SmartCard`, `Revision` = `revisionOf(ca, crl)`). PUK et clé de gestion aléatoires scellés (`smartcard-puk:`
  / `smartcard-mgmt:` + id), renvoyés seulement à `libreds-cli` par `POST /smartcards/enroll/begin` (code à usage unique,
  15 min, haché) ; une carte neuve reprend les secrets de la dernière ligne `pending`/`revoked` du même numéro
  (`previousSecrets`). Comptes : `dirsvc` suspend à la désactivation, révoque à la suppression (`RevokeCertificates`).
  Compagnon : `dcagent/smartcard.go` (clé KDC locale, `kdc.conf` via drop-in `KRB5_CONFIG`, CRL remplacée à chaud).
  Agents : `winagent` (Root + NTAuth, marqueurs `smartcard-root`/`smartcard-ntauth`), `linuxagent/smartcard.go` (SSSD
  `certmap`, `crl_file`, PAM `pam-auth-update`/`authselect`). Client : `internal/piv` (PIV en Go pur : APDU, YubiKey,
  PC/SC par le socket de pcscd sous Linux, `winscard.dll` sous Windows ; simulateur `piv/pivsim`), `internal/scenroll`
  (parcours d'enrôlement, `CheckPIN`), `cmd/libreds-cli/smartcard.go`. Test réel : `LIBREDS_TEST_VPCD=127.0.0.1:35963`
  (vsmartcard `vpcd` + pcscd lancé avec `--disable-polkit`). Doc `docs/cartes-a-puce.md`.
  Tokens sans application PIV (0.8.1, migration `0035`, `smartcards.card_kind` `piv` | `token`) : `scenroll.Token` /
  `EnrollToken` (PIN du token gardé sauf s'il est faible ; aucun secret conservé ; deux PIN refusés au plus si les
  essais sont inconnus), `internal/p11` (PKCS#11 par purego, sans cgo : `libreds-cli` lié dynamiquement sous Linux ;
  p11-kit puis OpenSC, `--module`), `internal/winsc` (Windows : KSP des cartes à puce, GUID par la CSP `PP_SMARTCARD_GUID`,
  PIN vérifié à `NCryptFinalizeKey`, pas de changement de PIN), objets marqués `LibreDS` / conteneurs `libreds-*`,
  certificats reconnus par l'émetteur `LibreDS Smart Card CA`. Renouvellement d'un token : numéro ou certificat
  présenté (`CardInfo.Certificate`). `libreds-cli` essaie PIV puis le token (`piv.ErrNoPIV`, `--token`). Test réel :
  SoftHSM (`internal/p11/p11test`, `softhsm2-util`).
  Connexion SSO par carte (0.8.3) : second port HTTPS (`http.certificate_listen`, défaut 8444 si TLS, `off`),
  `tls.RequestClientCert` + CA des cartes nommée (`certificateTLS`, `cmd/libreds/tls.go`), `Server.CertificateHandler`
  ne sert que `GET /sign-in/certificate?origin=&next=` (retour 303 même nom d'hôte, `cert_error=<code>`) ;
  `smartcard.VerifyLogin` (certificat actuel d'une carte active, UPN) branché par `sso.SetCertificateVerifier` ;
  `sso.SignInCertificate` (méthode `sc`, vaut MFA : `strongMethod`, pas d'étape `enroll`). Réplica : certificat relayé
  dans `X-LibreDS-Client-Certificate` (`replica.ClientCertificateHeader`), lu seulement d'un réplica (`isRelay`).
  EAP-TLS (0.8.4, migration `0036`, `radius_settings.eap_tls`) : `radius.Service.Certificates` (=
  `smartcard.RADIUSCertificates` : CA des cartes + numéros des certificats actuels des cartes actives) →
  `dcproto.RADIUS.ClientCA`/`Certificates` (`CertificateSerial` : hexadécimal minuscule sans zéros de tête) ; le
  compagnon ajoute `tls-config libreds_tls_client` (`libreds/clients.pem`) et `tls` au module `eap`, et en post-auth
  `if (&TLS-Client-Cert-Serial)` → `libreds_authz_tls` (helper `authz tls`, `certificateLogin`, raison
  `certificate_refused`, compte = celui de la carte). Test réel : `TestRADIUSReal` (eapol_test `eap=TLS`).
  Déblocage du PIN (0.8.5, migration `0037`) : codes de `smartcard_enrollments` avec `purpose = 'unblock'` (les
  routes d'enrôlement filtrent `purpose = 'enroll'`), donnés par `POST /smartcards/{id}/unblock` ou
  `POST /account/smartcards/{id}/unblock` (`ProveCode`, réglage `self_unblock`) ; PIV seulement (`ErrToken`),
  carte active. `BeginUnblock` (numéro de la carte vérifié : `ErrWrongCard`) renvoie `puk` et `new_puk` ; le nouveau
  est scellé dans `smartcards.puk_next` (mêmes données associées `smartcard-puk:`) et réutilisé tant que
  `FinishUnblock` ne l'a pas promu en `puk`. `scenroll.Unblock` : nouveau PIN choisi sur le poste,
  `ResetPIN` avec `puk` puis `new_puk` si refusé, `ChangePUK`, confirmation (`libreds-cli smartcard unblock`).
  Fichier .p12 (0.8.6, migration `0038`, `smartcard_settings.allow_files`, `card_kind` `file`) : `scenroll.EnrollFile`
  (clé RSA 3072 sur le poste, mot de passe ≥ 12 demandé avant le code, numéro `p12-` + SHA-256 du SPKI, go-pkcs12
  `Modern2023` ou `LegacyDES`, fichier temporaire puis renommage, `--force`) ; `fileTemplate` sans UPN, SID ni EKU
  d'ouverture de session (e-mail si le compte en a un, 365 jours au plus) ; renouvellement = même carte, nouveau
  numéro ; `VerifyLogin` sans contrôle d'UPN pour un fichier ; vérificateur SSO `(userID, software, err)` → méthode
  `swk` (un facteur : étape `mfa`/`enroll`) ; règle certmap SSSD `<EKU>clientAuth,1.3.6.1.4.1.311.20.2.2`.
- Session de la console (0.8.7) : `api.ts` appelle `setUnauthorizedHandler` sur un `401 unauthorized` ;
  `watchSession` (`session.svelte.ts`, branché dans `+layout.svelte`) retire une session complète (`markExpired` :
  `auth.expired`, `auth.expiredUser`, page gardée dans `sessionStorage` `libreds:return`), vérifie `GET /auth/session`
  seulement après `expires_at` ou `lastApiAnswer() + idle_timeout_seconds` ; repère `libreds:signed-in` pour un
  rechargement ; `forgetSignIn()` avant toute déconnexion volontaire ; `afterSignIn()` / `arrived()` pour le retour.
  Codes TOTP : composant `CodeInput.svelte` (six cases, `recovery` pour le lien vers un code de secours, `autosubmit`).
- Journal des connexions et vue MFA (0.9.0, sans migration) : `audit.SignIns` / `SummarizeSignIns`
  (`internal/audit/signins.go`) lisent `auth.login` (console, `details.method`), `sso.sign_in` (`details.methods`,
  raisons dont `bad_code`) et `sso.app_access` (`client_id`, `app`, écrit par `Consent` et les refus de `allowed`) ;
  `GET /sign-ins` (`audit.read`, `summary` 24 h sur la première page). `GET /mfa/overview` (`users.read`) :
  `sso.MFAOverview` (requêtes groupées `user_mfa`, `smartcards`, dernières connexions, `LinkedMFAAll`), `admins`
  par `auth.AccountsMFA` si `admins.read`. Pages `web/src/routes/sign-ins` et `web/src/routes/mfa`.
- Envoi d'e-mails (0.9.1, migration `0039`, table `smtp_settings` à une ligne) : `internal/mail` (`mail.Service` :
  `Settings`, `UpdateSettings`, `Send`, `Test`) ; mot de passe scellé (données associées `smtp-password`), jamais
  renvoyé (`password_set`) ni audité (`auditView`) ; `starttls` (exigé), `tls` implicite (TLS 1.2+, `RootCAs` pour les
  tests) ou `none` (compte refusé hors boucle locale : `auth_requires_tls`) ; AUTH PLAIN, sinon LOGIN ; messages en
  texte UTF-8 quoted-printable, `Auto-Submitted`. Statut `unverified` | `ok` | `failed` (`last_error` = réponse du
  serveur) mis à jour par chaque envoi. Routes `GET /smtp` (`system.read`), `PUT /smtp` et `POST /smtp/test`
  (`settings.write`, limité ; `409 smtp_not_configured`, `502 smtp_<code>`). Page `web/src/routes/smtp`.
  Commandes d'inscription (0.9.1) : `Server.pinFor` n'ajoute `ca_sha256` que si le nom est couvert par le certificat
  propre de la console (`selftls.Covers`, `Options.ConsoleCovers`) ou n'a pas de point d'entrée `acme` valide (hors
  staging) ; `dcproto.FetchCAWith` refuse un nom que le certificat épinglé ne porte pas, avec un message en français.
- Mots de passe et paramètres (0.9.2, sans migration) : `directory.PasswordPolicyProvider` (`samba/pwpolicy.go` :
  attributs de l'objet domaine, PSO `msDS-PasswordSettings` dans `CN=Password Settings Container,CN=System`, durées
  en ticks négatifs, `MinInt64` = jamais) ; `dirsvc/pwpolicy.go` (validation, groupes de sécurité globaux seulement,
  entrées hors groupes gardées, audit `password_policy.*`) ; routes `/password-policy` (`users.read` /
  `settings.write`). Mots de passe temporaires : `temporaryPassword(minLength)`, longueur portée à `requiredLength`
  (plus grande longueur minimale du domaine et des PSO) après un refus `ErrPasswordPolicy`. Utilisateurs :
  `password_never_expires` (`DONT_EXPIRE_PASSWORD`), `password_expires` (`msDS-UserPasswordExpiryTimeComputed`),
  `account_expires` (dernier jour, fuseau du serveur ; `Expires` à l'heure zéro = jamais), soumis à
  `guardPrivileged`. `GET/PUT /settings` : `org.Update` (nom, format des identifiants), audit `settings.update`.
  Comptes de service : `User.ServiceAccount` posé par `dirsvc.markService` (`sso.ServiceAccountMatcher`, via
  `SetSessionRevoker`) ; création dans une OU de service et réinitialisation sans `must_change_password` → mot de
  passe actif (`pwdLastSet` ≠ 0) et `DONT_EXPIRE_PASSWORD`.
- Sauvegardes (0.10.0, migration `0040`, tables `backup_settings` à une ligne, `backup_destinations`, `backup_controllers`,
  `backup_runs`) : `internal/backup` ; archive tar chiffrée age (`ParseRecipient` : `age1…` ou clé SSH) =
  `database.dump` (pg_dump custom), `files/<chemin>` (ConfigDir, DataDir sauf `backups` et `hydra`),
  `directory/<contrôleur>.tar.bz2`, `manifest.json` en dernier ; contrôles avant chiffrement (`checkDump`,
  `checkSambaBackup`, clé maîtresse). Annuaire : `SyncController` (appelé par `POST /dc/policy`, fonction `backup`) →
  `dcproto.Policy.Backup` tant que `dir_state` vaut `requested`/`uploading` ; compagnon (`dcagent/backup.go`)
  `samba-tool domain backup offline`, envoi par `POST /dc/backup/{run}/chunk?offset=` (4 Mio, `409 backup_offset`
  → reprise) puis `/done` (taille + SHA-256) ; attente 20 min sinon « Partielle ». Destinations (`targets.go`) :
  `folder` (sous `FolderRoots`, `ReadWritePaths` de `libreds.service`), `sftp` (clé Ed25519 générée, clé d'hôte
  épinglée), `s3`, `smb`, `webdav` ; secret scellé (données associées `backup-destination:<id>`) ; conservation
  `Expired` (jours + mois), locale `keep_local`. Permission `backups.write` (« * » seulement, hors `Known`),
  lecture `system.read`. CLI `libreds backup verify|restore` (`cmd/libreds/backup.go`) : `Extract` vérifie tout avant
  d'écrire, `RestoreTest` (base jetable `libreds_restore_test_<hex>`), `record-test` relancé sous `libreds`,
  `SafetyCopy` (0600) avant `RestoreDatabase`/`RestoreFiles` ; l'export est copié pour `postgres` (`postgresDump`,
  `/var/lib/libreds` est en 0750). Tests réels : `LIBREDS_TEST_SMB_SHARE` (partage du DC de test),
  `LIBREDS_TEST_SAMBA_CONF` (vraie sauvegarde du compagnon). Doc `docs/sauvegarde.md`.
- Alias d'adresse (0.10.1, sans migration) : `directory.User`/`Group.Aliases`, `UserInput`/`GroupInput.Aliases`
  (`*[]string`) ; `samba/addresses.go` (`proxyAddresses` : `SMTP:` principale + `smtp:` alias, autres préfixes gardés,
  entrées SMTP retirées sans alias ; `AddressOwners` cherche `mail`, `smtp:` et UPN) ; `dirsvc/addresses.go`
  (`cleanAliases`, 50 au plus, `addressChange.check` : `aliases.<index>` `invalid`|`taken`, `aliases`
  `mail_required`|`too_many`, `mail` `taken`) ; `updateUser` n'applique `guardPrivileged` aux adresses que si elles
  changent (`addressesChanged`). Doc Postfix `virtual_alias_maps` dans `docs/messagerie.md`.
- E-mail à l'inscription (0.10.1, migration `0041`) : `device_tokens.notify_email` copié dans `devices.notify_email` ;
  `devices.notify_state` `''` → `error` (première erreur, hors `agentproto.RestartRequired`) → `done` (révision
  appliquée sans erreur), changé dans `Sync` sous verrou de ligne, e-mail envoyé après validation en arrière-plan
  (`devices.Service.Mail`, `ConsoleURL` = `http.public_url`, `WaitNotifications` pour les tests), audit `device.notify`.
- Clés SSH des comptes (0.10.2, migration `0042`, table `user_ssh_keys`) : `internal/sshkeys` (`Store` : `Add`, `List`,
  `Update`, `Delete` ; ligne `type base64` sans options, `from_hosts` validés par `cleanFrom`, 20 clés par compte,
  `ssh_keys.*` dans l'audit) ; suspension / effacement avec le compte par `dirsvc` (`CertificateRevoker` `disabled` /
  `deleted`, nouvelle interface `CredentialRestorer` à la réactivation) et `Reconcile` toutes les 2 min (compte
  disparu, désactivé ou expiré, renommé). `Policy.SSHKeys` (`agentproto.SSHUserKeys`, `devices.Service.SSHKeys`)
  envoyé seulement si l'agent annonce `FeatureSSHKeys` (`agent.SSHKeysSystem`), `policy(deviceID, facts)`.
  `linuxagent/ssh.go` : `/etc/ssh/libreds_authorized_keys/<nom>` (0.15.1 : un fichier par forme du nom, `accountFiles` :
  court si `ShortNames`, `nom@domaine`, `netbios\nom`, UPN (`SSHUserKeys.UPN`, `user_ssh_keys.user_upn`, migration `0050`,
  suivie par `Reconcile`) ; noms de `/etc/passwd` et noms portés par deux comptes écartés ; `checkKeysFile` : `sshd -T`
  à chaque changement de la configuration de sshd), SSSD non bloquant (`sssdRestart`, `errors.Join`),
  `SSHDConf(SSHDOptions)` avec `AuthorizedKeysFile` (valeur en place + dossier, `keysFiles` refuse un drop-in lu
  avant `libreds.conf` qui la définit). API `/users/{id}/ssh-keys` (`users.read` / `users.write` + `guardPrivileged`)
  et `/account/ssh-keys` ; console `#lib/components/SSHKeys.svelte`. Test réel : `TestRealSSHD`.
  0.23.3 : `internal/sshalgo` (`PostQuantum` : type `*mldsa*`/`*slh-dsa*` avant le base64) → code `post_quantum`
  (`sshkeys.parseKey`, `sshca.ErrPostQuantumKey` ⊂ `ErrBadKey`, `backup.ErrPostQuantumSSH`) ; sauvegardes : clé SSH
  autre que `ssh-ed25519`/`ssh-rsa` → `backup.ErrSSHKeyType`, code `ssh_type`.
- Élévation temporaire (0.11.0, migration `0043`, tables `elevation_rules`, `elevation_requests`) : `internal/elevation`
  (`Store` : règles par groupes imbriqués via `dir.UserGroups`, ordinateurs ou tous, `max_hours` 1–8 ; demande qui fige la
  règle, une seule ouverte par compte et règle (index unique partiel), durée à partir de l'approbation, réponse sous
  `AnswerWithin` 24 h ; `Approve` revérifie compte, éligibilité et `SafeLogin`, refuse l'auto-approbation (nom ou
  `directory_guid` du compte lié) ; `Sweep` / `Run` chaque minute sur le primaire → `elevation.expire` ; règle
  désactivée ou supprimée et `RevokeCertificates` → `elevation.end`). Permission `elevation.approve` (`Known`, rôle
  `device_admin`). E-mails asynchrones (`mail.go`, rien si `mail.ErrNotConfigured`, audit `elevation.notify`).
  `devices.Service.Elevations` (`ElevationSource.ActiveGrants`) → `Policy.Elevations` seulement si l'agent annonce
  `agentproto.FeatureElevation` ; agents : `agent.ElevationSystem` (`ExpireElevations` appelé quand la synchro échoue),
  `linuxagent.Sudoers(p, now, notAfter)` (`user[@domaine] ALL=(ALL:ALL) NOTAFTER=…Z`, `sudoUser` ; sudo-rs refuse
  `NOTAFTER` : `applySudo` réessaie sans, `Linux.plainSudo`, retrait par l'agent), `winagent` (SID dans
  Administrateurs, `State.Managed["elevations"]` = `"<SID> <fin RFC 3339>"`, retrait hors ligne). API
  `/policies/elevation`, `/elevations/{id}/approve|deny|revoke`, `/account/elevations`. Console
  `web/src/routes/elevation`, `web/src/routes/compte/Elevation.svelte` (`/compte#elevation`). Doc `docs/elevation.md`.
- Durée des sessions de la console (0.11.1, migration `0044`, table `console_session_settings` à une ligne) :
  `auth.Service.Limits` (cache 30 s, `NULL` = valeur du fichier `auth.session_ttl` / `auth.idle_timeout`),
  `SetLimits` (1–24 h, 5 min–8 h, inactivité ≤ durée ; `LimitErrors` `range` | `idle_over_ttl` ; audit
  `settings.sessions`), via `PUT /settings` (`optionalInt` : `null` = fichier, absent = inchangé).
  `auth.ExtendSession` / `POST /auth/session/extend` (étape `full`) : sans preuve, activité ; avec TOTP, code de
  secours ou mot de passe (compte sans TOTP), `expires_at = GREATEST(expires_at, now() + durée)`, audit
  `auth.session_extend` ; codes faux comptés par `countMFAFailure` (`422 invalid_code` | `invalid_password`, pas
  401 que la console prend pour une session finie ; 5ᵉ → session supprimée, `401 too_many_codes`).
  Console : `#lib/components/SessionWarning.svelte` (monté dans `+layout.svelte` sous le shell) : fenêtre et titre
  d'onglet alterné 15 min avant la fin (inactivité : min(15 min, délai / 2), fin comptée 1 min plus tôt car le
  serveur ne note l'activité qu'une fois par minute) ; activité partagée entre onglets (`localStorage`
  `libreds:activity`, hors appels `/account` et `/sign-in`), prolongation diffusée par `libreds:session-end`.
- Mot de passe SSH des serveurs (0.11.2, sans migration) : `agentproto.Facts.SSHPassword` (`allowed` | `refused`, vide si
  inconnu), lu par `linuxagent.sshPassword` (`sshd -T`, 10 s) et `SSHPasswordFrom` (`passwordauthentication`, ou
  `kbdinteractiveauthentication`/`challengeresponseauthentication` avec `usepam`) ; affiché dans Ordinateurs, jamais modifié.
- Détails d'un utilisateur (0.11.3, sans migration) : `samba.UserAttributes` (`samba/userattrs.go` : LDAP `*` + attributs
  calculés, `secretAttrs` écartés, `directory.Attribute` `kind` `text|guid|sid|time|flags|binary`, binaire en base64 et
  taille dans `decoded`) via `dirsvc.UserAttributes` (comptes cachés refusés) ; `GET /users/{id}/attributes` (`users.read`,
  non audité comme les autres lectures) ; console `web/src/routes/users/UserAttributes.svelte` (`Modal` `wide`).
- Boîtes partagées (0.11.4, migration `0045`, tables `shared_mailbox_settings` à une ligne (GUID de l'OU) et
  `shared_mailbox_access`) : `dirsvc/shared.go` ; une boîte = compte désactivé directement dans l'OU « Boîtes partagées »
  (`ensureSharedOU` au premier usage), mot de passe aléatoire jamais gardé, `DONT_EXPIRE_PASSWORD` ; `User.SharedMailbox`
  posé par `markShared` ; garde-fous `ErrSharedMailbox` (réinitialisation, réactivation → `409 shared_mailbox`) et
  `ErrSharedOU` (création ou déplacement dans l'OU → `409 shared_mailbox_ou`) ; `forgetAccess` à la suppression d'un
  utilisateur ou d'un groupe et à la sortie de l'OU. Accès `none|read|full` + `send_as` par utilisateur ou groupe
  (développé en membres actifs, imbriqués, « Domain Users » = tous ; droit le plus large gardé). `GET /mail/sync`
  (`authClient` avec l'usage IMAP) → `libreds mail-sync` (`cmd/libreds/mailsync.go`, clés `doveadm`, `senders_map`,
  `postmap`, `state_file` dans `auth-check.conf`) : `doveadm acl set|delete` des entrées `user=` sur tous les dossiers,
  table `smtpd_sender_login_maps` + `postmap`. Test réel : `LIBREDS_TEST_DOVEADM` (commande doveadm d'un Dovecot avec
  `acl` et espace de noms partagé ; `postmap` utilisé s'il est installé). Console `web/src/routes/shared-mailboxes`.
- Accès conditionnel (0.12.0, migration `0046`, tables `ca_networks`, `ca_rules`, index partiel des `sso.sign_in` réussis) :
  `internal/sso/condaccess.go` ; règles `on|report|off` (défaut `report`), groupes inclus/exclus (GUID, imbriqués), cibles
  (`client_id` ou `libreds:account` = Mon espace ; vide = tout), condition `always|outside_networks|inside_networks|new_ip`
  (adresse ou /64 absente des connexions réussies du compte sur 30 jours avant la session)`|not_domain_device` (pas `wia`),
  action `mfa` (`strongMethod`)`|smartcard` (`sc`)`|block` ; la plus stricte l'emporte, les règles en rapport sont notées
  sans effet. Mon espace évalué dans `nextStage` (`ErrCABlocked` → session fermée, `ErrCertificateRequired`, sinon étape
  `mfa`/`enroll`) ; applications dans `AcceptLogin` par `applyCA` (`ErrStepUp` → `409 step_up_required` + `details.stage`,
  demande silencieuse → `access_denied` ou `interaction_required`), résultats gardés dans `caPending` (clé session Hydra
  + client) jusqu'au `Consent`. Résultats dans les détails `ca` de `sso.sign_in`/`sso.app_access` → `conditional_access` de
  `GET /sign-ins`. Adresse = `audit.ActorFrom` (`http.trusted_proxies`, relais d'un réplica). `DeleteClient` → `forgetCAApp`.
  API `/policies/conditional-access` (`sso.read` / `policies.write`, audit `ca_rule.*`, `ca_network.*`, `409 network_in_use`) ;
  console `web/src/routes/conditional-access`. La console d'administration n'est pas concernée. Doc `docs/acces-conditionnel.md`.
- Adhésion automatique (0.13.0, migration `0047`, table `auto_groups` clé `group_guid` en minuscules) : `internal/autogroups`
  (une règle par groupe, `match` `all`|`any`, conditions `attribute`/`operator`/`values` ; attributs `department`, `title`,
  `company`, `office`, `city`, `country`, `employee_type` (`samba` : `company`, `physicalDeliveryOfficeName`, `l`, `co`,
  `employeeType`), `mail_domain`, `ou` (GUID, sous-OU comprises), `state` ; 20 conditions, 50 valeurs). Groupe géré =
  ni intégré ni privilégié (`directory.PrivilegedGroups`, parents par `dirsvc.GroupParents`) ; comptes intégrés et boîtes
  partagées jamais ajoutés, tout autre membre non conforme retiré (`ApplyManagedMembers`, sans audit propre). Erreur
  (`last_error` : `group_missing`, `privileged`, `builtin`, `unknown_ou`, `no_accounts`, `directory`) = rien changé, audit
  `auto_group.sync` à l'apparition seulement. `Run` sur le primaire (5 min + `dirsvc.changed()` après 3 s de calme) ;
  `dirsvc.SetManagedGroups` : `ChangeMembers` → `409 managed_group`, création d'utilisateur sans les groupes gérés,
  `Group.AutoMembership`, `DeleteGroup` → `ForgetGroup`. API `/auto-groups` (`users.read` / `groups.write`, audit
  `auto_group.*`) ; console `web/src/routes/auto-membership`. Doc `docs/adhesion-automatique.md`.
- Webhooks (0.14.0, migration `0048`, tables `webhooks`, `webhook_deliveries`) : déclencheur `audit_events_webhooks`
  (`webhook_enqueue()`, dans la transaction de l'audit) ; événements `*`, action exacte ou `famille.*`, échecs si
  `include_failures`, jamais `webhook.test`, webhooks actifs seulement. `internal/webhooks` : secret `lds_whs_` scellé
  (données associées `webhook:<id>`, `secret_hint`), ancien gardé 24 h (`previous_secret`, deux `v1=`) ; signature
  `v1=<hex HMAC-SHA256(secret, "<ts>.<corps>")>` ; URL `https` (`http` boucle locale), sans identifiants ni fragment,
  `RedactURL` dans l'audit ; 20 webhooks. `Run` sur le primaire (2 s, `FOR UPDATE SKIP LOCKED`, bail 5 min, 50 envois,
  séquentiel par webhook), confiance système + CA interne (`CAFile`) + `ca_certificate`, redirections refusées,
  10 s ; reprises 1 min → 12 h, 8 essais puis `failed` ; codes `http_status|redirect|timeout|dns|refused|connection|
  tls|tls_certificate|invalid_url` (messages jamais gardés) ; envois terminés effacés après 30 jours. Permission
  `webhooks.write` (« * » seulement, hors `Known`), audit `webhook.*`. `GET /api/openapi.json` (JSON de la spec,
  `info.version` = version ; une clé en double dans `openapi.yaml` le casse : `TestOpenAPIJSON`). Console
  `web/src/routes/api-webhooks` (explorateur : `openapi.ts`, `Explorer.svelte`, `Schema.svelte`, `Try.svelte` ;
  modifications seulement après autorisation). Doc `docs/api-webhooks.md`.
- Corbeille (0.15.0, migration `0049`, table `recycle_bin` clé `object_guid` en minuscules) : `directory.RecycleBinProvider`
  (`samba/recyclebin.go` : objets de `CN=Deleted Objects` avec le contrôle show_deleted, ordinateurs exclus ; réanimation =
  modification du DN de l'objet supprimé (suppression de `isDeleted`, nouveau `distinguishedName`) avec `accountExpires=1`,
  puis second modify `userAccountControl` désactivé + `accountExpires=0` : Samba refuse `userAccountControl` dans la
  réanimation ; `ErrParentMissing`, `ErrLoginTaken` ; `tombstoneLifetime`, 180 jours par défaut). Ne jamais activer la
  corbeille AD optionnelle. `dirsvc/recyclebin.go` : `DeleteUser`, `DeleteSharedMailbox`, `DeleteGroup`, `DeleteOU`
  appellent `keep` (copie `binSnapshot` : objet, groupes et membres par GUID, responsable, `privileged` calculé sur la
  liste des groupes, accès aux boîtes partagées) avant de supprimer, `unkeep` si la suppression échoue. `Restore` :
  réanimation, attributs (adresses prises → avertissements), nouveau mot de passe (`must_change_password` sauf compte de
  service ; aucun pour une boîte partagée), groupes (gérés ignorés), membres, accès, réactivation si l'objet était
  actif ; audit `users|groups|ous.restore`. `Forget` = copie effacée (`snapshot` NULL, `forgotten_at`), objet caché,
  audit `recycle_bin.forget`, permission `recycle_bin.purge` (« * » seulement, hors `Known`) + `current_code`.
  Restauration : `users.write` ou `groups.write`, `admins.write` si privilégié (`403 privilege_escalation`). Les
  recherches « in chain » (`GroupsOf`) échouent pour tout l'annuaire si un groupe garde un lien vers un objet supprimé :
  ne jamais ajouter un membre par son DN d'objet supprimé. Console `web/src/routes/recycle-bin`. Doc `docs/corbeille.md`.
- Supervision et GELF (0.16.0, migration `0051`, tables `gelf_settings` à une ligne, `gelf_outbox`, `health_alerts`) :
  `internal/gelf` ; file remplie par les déclencheurs `audit_events_gelf` (flux `sign_ins` pour `auth.login`,
  `sso.sign_in`, `sso.app_access`, sinon `audit`), `radius_events_gelf`, `tacacs_events_gelf` (`network`), et par
  `gelf.Service.Emit` (flux `attempts`, `tokens`, `health` ; sans effet si l'export est arrêté ou le flux non choisi ;
  60/min par flux + `rateKey`, `_suppressed`). `Run` sur le primaire (2 s, `FOR UPDATE SKIP LOCKED`, 500 par lot,
  reprises 5 s → 5 min, `MaxQueue` 100 000 : plus anciens abandonnés, `dropped`) ; UDP gzip + fragments, TCP séparé
  par NUL, TLS (système + `CAFile` + `ca_certificate`) ; codes `dns|refused|timeout|tls|tls_certificate|connection|
  too_large`. Tentatives : `signInAttempt` (déféré dans `login`, `mfa`, `userSignIn`, `userMFA`, Kerberos) et
  `checkAttempt` (`logCheck` de `/auth/check`) ; jetons : `badToken` dans chaque `authenticate*` et inscription,
  `watchTokenEndpoint` (401 de `/oauth2/token` → Client ID seulement). `tokenID` ne garde que `lds_(svc|app|dev|enr)_<id 8>`
  d'un jeton au bon format, sinon le préfixe : jamais une partie du secret. `internal/health` (primaire, chaque minute) :
  `Check` → alertes (clé `kind[:sujet]`), `after` = délai avant ouverture, résolues si absentes (sauf contrôle en
  erreur), GELF à l'ouverture, au changement de gravité et à la résolution. Routes `/monitoring/alerts`,
  `/monitoring/gelf` (`system.read`), `PUT /monitoring/gelf` et `/monitoring/gelf/test` (`monitoring.export`,
  « * » seulement, hors `Known` ; audit `gelf.*`). Console `web/src/routes/monitoring`. Doc `docs/supervision.md`.
- Sites et réplication (0.17.0, sans migration) : `directory.SitesProvider` (`samba/sites.go` : sites avec `CN=NTDS Site
  Settings` et `CN=Servers`, sous-réseaux, liens de `CN=IP,CN=Inter-Site Transports`, renommage par ModifyDN (les `siteList`
  suivent), contrôleur déplacé par ModifyDN de son objet serveur) ; `dirsvc/sites.go` (`CanonicalPrefix` : `invalid` |
  `too_wide` | `not_network` ; liens coût 1–32767, intervalle 15–10080 multiple de 15 ; `refuseUnlinked` → `UnlinkedError`
  `409 site_unlinked` si un site à contrôleurs serait coupé, seulement avec ≥ 2 sites à contrôleurs ; `ErrSiteNotEmpty`) ;
  audit `site.*`, `subnet.*`, `site_link.*`, `site.move_controller`. Tâches du compagnon `replicate`
  (`dcproto.ReplicatePayload` : partenaire + partitions prises des liens entrants de sa santé, `samba-tool drs replicate
  127.0.0.1`) et `fsmo_transfer` (`samba-tool fsmo transfer --role=all`, vérifié par `fsmo show`) ; `dc.Service.Replicate` /
  `TransferFSMO` (`queueAction` : contrôleur actif, compagnon ≥ `dcproto.TopologyJobsVersion`, une seule en attente,
  `ErrUnknownPartner`, `ErrHoldsRoles`), audit `dc.replicate`, `dc.fsmo_transfer` ; FSMO avec `current_code`, refusé aux
  comptes de service. SYSVOL reste servi par le primaire. Agent Linux : `putMode` + `sssdConfModeOK` (`sssd.conf` en
  `0600` ou `0640` : l'unité de SSSD 2.10 fait `chmod -R g+r /etc/sssd` à chaque démarrage), fichiers réécrits et
  redémarrages de SSSD notés dans le journal. Routes `/sites…` (`system.read` / `settings.write`),
  `/controllers/{id}/replicate|fsmo` ; console `web/src/routes/sites`. Doc `docs/sites.md`.
- Mises à jour depuis la console (0.18.0, migration `0052`, table `update_runs`, index unique partiel : une ouverte) :
  `internal/pkgupdate` (`Updater.Install` : `apt-get update`, `apt-cache show p=V`, `install --only-upgrade` des paquets
  LibreDS installés à la version exacte, `--force-confold`, `dpkg-query` ; `Status` JSON 0644 ; `Request` `{id, version}`
  lue sans suivre de lien puis effacée). Console : la console écrit `DataDir/update/request.json`, `libreds-update.path`
  lance `libreds-update.service` (root, `libreds update-run`, statut `/var/lib/libreds-update/status.json`). Contrôleurs :
  tâche `update` (`dcproto.UpdatePayload`, compagnon ≥ `dcproto.UpdateJobsVersion`), `systemd-run` de `libreds-dc
  update-run` (unité séparée), statut `/var/lib/libreds-dc/update.json` renvoyé dans `Health.Update`. `internal/upgrade`
  (primaire, toutes les 5 s) : sauvegarde (`backup.StartFor(ctx, "update")`, reprise d'une réussie < 1 h,
  `backup_not_configured` sauf `skip_backup`) → `pending` → `running` → `ok`/`failed`, délais 5 min / 30 min / 90 min,
  audit `update.start` / `update.finish` ; version des contrôleurs = celle de la console, qui doit être la dernière
  (`console_outdated`), contrôleur local mis à jour avec la console. Permission `updates.install` (« * » seulement,
  hors `Known`) + `current_code` (`requireInteractive`, `confirmCode` de `handlers_sites.go`). Console
  `web/src/routes/updates`. Doc `docs/mises-a-jour.md`.
- Applications SAML 2.0 (0.19.0, migration `0053`, tables `saml_clients` (une ligne par client `kind = 'saml'`, jamais
  dans Hydra : `inHydra`), `saml_idp` à une ligne, `saml_requests`, `saml_participants`, `saml_logouts`) : fournisseur
  d'identité `crewjam/saml` (BSD-2) dans `internal/sso/saml_*.go`, servi par LibreDS sur le primaire hors API
  (`samlPages` dans `internal/api/handlers_saml.go` : `/saml/metadata|sso|slo|launch/{id}|continue/{id}|logout`, CSP
  `sso.SAMLPageCSP`, `ssoAllowed` laisse passer `/saml`). Clé RSA 3072 scellée (données associées `saml-idp`), certificat
  10 ans ; ACS = `redirect_uris` (HTTP-POST, la première pour l'IdP-initiated). `SAMLArrive` valide la demande (signature,
  `IssueInstant` ≤ 90 s) puis la garde 15 min ; `AcceptSAML` (`POST /sign-in/saml`, étape `full`) refait `allowed`,
  ForceAuthn (`ErrReauth`), accès conditionnel (`appCA`, `ErrStepUp`), reconstruit la demande gardée (sans `Validate`),
  signe (`samlResponse`), note le participant (`sessionIndex` = empreinte de la session) et `sso.app_access` ;
  `SAMLContinue` remet le formulaire une fois au navigateur de la session. SLO : `ServeSAMLSLO` (indice entité + NameID
  dans le contexte, `samlSessions` traceur/invalideur, audit `sso.saml_logout`) ; `SignOut` et `Logout` (Hydra) gardent
  les participants avec service de déconnexion dans `saml_logouts` (jeton haché) → `/saml/logout?t=` → `StartLogout`.
  `PurgeSessions` purge aussi requêtes et déconnexions expirées. Test réel : `TestSAMLAPI` (fournisseur de service
  `crewjam/saml` simulé). Console : `web/src/routes/sso` (`saml.ts` lit les métadonnées). Doc `docs/sso-saml.md`.
- Conformité RGPD / NIS2 (0.20.0, migration `0054`, tables `audit_chain` à une ligne, `audit_pending`, `audit_seals`,
  `audit_anchors`, `retention_settings` à une ligne, `privacy_requests`) : `internal/compliance`. Chaîne : déclencheur
  `audit_events_pending` → `Seal` (primaire, 2 s, `FOR UPDATE` sur `audit_chain`) ; maillon = SHA-256 (domaine, précédent,
  numéro, champs techniques, `pii_hash`) ; `pii_hash` = SHA-256 salé des champs nominatifs (salt NULL + `erased_by` après
  effacement). `audit_events_immutable` refuse UPDATE/DELETE sauf `set_config('libreds.audit_pseudonymize'|'libreds.audit_purge',
  'on', true)` : ne jamais modifier `audit_events` autrement. Ancrages Ed25519 (clé scellée, données associées `audit-anchor`,
  message `AnchorMessage`) : quotidien = événement `audit.anchor` (GELF, webhooks), purge = point de départ de `Verify`.
  `Run` : scellement, puis chaque jour purge (après `purge_after`), ancrage, vérification (`StartVerify`, résultat dans
  `audit_chain.verify_result`). Conservation (`Purge`) : `audit_days` (audit, demandes closes), `network_days` (RADIUS,
  TACACS+), `delivery_days` (webhooks, GELF, alertes résolues, mises à jour, sauvegardes) ; plus de purge dans les modules.
  Demandes (`privacy.manage`, « * » seulement, hors `Known`) : échéance 1 mois, une prolongation à 3 ; `ExportData` ;
  `Erase` (compte absent de l'annuaire, identifiants libres, pas de compte de la console ; `current_code`) supprime les
  données propres, oublie la corbeille, remplace les identifiants par `pseudonym` (HMAC, clé `audit-pseudonym`) dans les
  journaux et colonnes d'auteurs (`replacer` : mots entiers, ≥ 3 caractères ; `personalKeys` vidés pour les événements du
  compte). Alertes `audit_chain_broken`, `audit_unsealed`, `privacy_overdue`, `privacy_due_soon`. Console
  `web/src/routes/compliance`. Doc `docs/conformite.md`.
- Score de sécurité (0.21.0, migration `0055`, tables `security_score_resolutions`, `security_score_history`) :
  `internal/secscore` ; contrôles déclarés dans `definitions` (`checks.go` : id, catégorie, impact, lien, permission des
  éléments), données lues une fois par calcul (`inputs`) ; statuts `pass|partial|fail|not_applicable|error`, les deux
  derniers hors du total (`dc.ErrNotReady` → sans objet). Score = arrondi(100 × points / total). Rapport gardé 1 min
  (`?refresh=true`), résolutions appliquées à chaque lecture (`alternate` = tous les points, `accepted` = aucun,
  audit `security_score.resolve|unresolve`). `Run` (primaire, toutes les heures) : un relevé par jour, 400 jours.
  API : éléments retirés (`items_hidden`) sans la permission de `ItemsPermission()`. Nouveau contrôle : entrée dans
  `definitions`, textes dans `web/src/routes/security-score/texts.ts`, ligne dans `docs/score-securite.md`.
- Passkeys et passe d'accès temporaire (0.22.0, migration `0056` : `sso_settings.passkeys`, tables `user_passkeys`,
  `webauthn_ceremonies`, `temporary_access_passes`, étape `setup` dans la contrainte de `user_sessions`) :
  `internal/sso/passkeys.go` (`go-webauthn`, BSD-3) ; RP ID = nom d'hôte de l'émetteur, seule origine = l'émetteur
  (`Passkey.Usable` compare `rp_id`, `usablePasskeys` aussi pour `MFA()`) ; clé découvrable et UV exigées, pas
  d'attestation ; `userHandle` = octets du GUID ; cérémonies (`register|mfa|login`) en base 5 min, prises par
  `DELETE … RETURNING` (session vérifiée), 5000 connexions en attente au plus (`ErrBusy`) ; compteur revenu en arrière
  → refus `passkey_cloned` ; 10 passkeys par compte. Méthodes `passkey` et `tap` fortes (`strongMethod`) ; `nextStage` :
  `tap` → `StageSetup`, facteur = TOTP ou passkey, mot de passe temporaire à changer sauf passkey sans `pwd`.
  Inscription depuis une session non forte avec TOTP → `ProveCode(current_code)`. `internal/sso/tap.go` : code
  `XXXX-XXXX-XXXX-XXXX` (alphabet sans 0/O/1/I/L), SHA-256(`libreds-tap:` + GUID + code normalisé), un par compte, 1–8 h,
  début ≤ 30 jours, 5 essais puis retrait (audit `user.tap.revoke`, `too_many_codes`) ; session `setup` = min(fin du
  passe, 1 h), seulement `/sign-in/totp*` et `/sign-in/passkeys*` (`userSetup`), TOTP remplacé sans code et verrou levé.
  API : `handlers_passkeys.go` (`users.mfa` + `guardPrivileged` ; refus des comptes intégrés, de service, boîtes
  partagées `409 tap_refused`). Tests : authentificateur logiciel `internal/webauthntest` (ES256, attestation `none`).
  Console : `#lib/webauthn.ts`, `routes/compte/Passkeys.svelte`, `routes/users/UserPasskeys.svelte`. Doc `docs/passkeys.md`.
- Mise à jour des agents (0.23.0, migration `0057` : table `agent_update_settings` à une ligne, colonnes `update_*` de
  `devices`) : `internal/devices/agentupdate.go` ; version cible = celle de la console (`devices.Service.Version`),
  mode `off|pilot|all` (défaut `off`), plateformes, plage horaire (peut passer minuit), `max_parallel` (ligne des réglages
  verrouillée avant de compter les mises à jour en cours). `syncUpdate` (fin de `Sync`) : demande
  `SyncResponse.Update{ID, Version, SHA256, Size}` (MSI via `Service.Installer` = `agentFile.info`) aux agents qui
  annoncent `FeatureSelfUpdate`, joints, de version analysable plus ancienne ; états `sent|running|ok|failed`, délais
  30 min / 90 min, `ok` encore ancien après 30 min → échec, reprises 1 h puis 6 h, 3 échecs → `RetryUpdate` ; rapport
  `SyncRequest.Update` acquitté par `UpdateAck` ; audit `device.update_start|finish|pilot|retry`, `agent_update.settings`.
  Agent (`internal/agent/update.go`) : ID lancé une fois, `update/request.json` + `status.json`, `RunUpdate` (commande
  `update-run`) revérifie l'installateur ; `linuxagent/update.go` (`systemd-run`, `pkgupdate.Updater{Packages}.Upgrade`),
  `winagent/update*.go` (copie de l'exe détachée, `msiexec`, codes 0/3010/1641, journal UTF-16). Routes
  `/agent-updates` (`devices.read` / `updates.install` + `current_code`), `/devices/{id}/agent-update` ; console
  `web/src/routes/updates/Agents.svelte` ; alerte `agent_updates_failed`. 0.23.1 : colonne **Agent** de la page
  Ordinateurs (`agentState` sur `update.version_state`/`supported`), colonne **Règles** (ex-« État »), commande
  manuelle pour un agent sans `self_update` (`GET /agent-updates` → `windows`). `GET /system` renvoie `authorities`
  (CA interne, SSH, cartes à puce) pour la vue d'ensemble (plus de carte step-ca).
- Personnalisation (`internal/branding`, migration `0023`, table `branding` à une ligne) : nom, logo (SVG filtré
  par `safeSVG`), couleurs (contraste ≥ 4,5 avec le blanc), fond, textes, liens ; `GET /branding` public (aussi
  sur un point d'entrée `sso`), images servies avec ETag et CSP `sandbox` ; limite de corps propre à
  `/branding` (`brandingBodyBytes`). Console : `#lib/branding.svelte.ts` (variables CSS, cache localStorage),
  `Logo.svelte`, `BrandFooter.svelte`.
