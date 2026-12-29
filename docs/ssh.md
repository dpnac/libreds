# Autorité SSH

LibreDS 0.6.0 signe des **certificats SSH courts** pour les comptes de l'annuaire. L'utilisateur en
obtient un après sa connexion SSO, depuis Mon espace ou avec `libreds-cli ssh login`. Les serveurs Linux
inscrits l'acceptent sans `authorized_keys` à distribuer et présentent un certificat d'hôte que les postes
reconnaissent. Les clés `authorized_keys` et les mots de passe continuent de fonctionner.

Depuis 0.10.2, LibreDS garde aussi les **clés publiques des comptes** (fiche de l'utilisateur, Mon espace)
et les installe sur les serveurs Linux : voir [Clés publiques des comptes](#clés-publiques-des-comptes),
par exemple pour un agent ou un automate qui se connecte par clé.

L'autorité est intégrée à LibreDS : deux clés Ed25519 (utilisateurs, serveurs) créées à la première
activation, scellées avec la clé maîtresse (`/var/lib/libreds/master.key`) et jamais affichées ni
exportées. Seules leurs clés publiques sont diffusées.

## Activer

Page **Autorité SSH** (Authentification), permission `policies.write` :

- **Activer l'autorité SSH** (désactivée par défaut) ;
- **Validité des certificats d'utilisateur** : 1 à 24 heures (12 par défaut) ;
- **Autorisé par les certificats d'utilisateur** (0.7.6) : terminal, transfert de l'agent SSH et transfert de
  ports cochés par défaut ; transfert X11 et script `~/.ssh/rc` décochés. Chaque case ajoute l'extension OpenSSH
  correspondante (`permit-pty`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-X11-forwarding`,
  `permit-user-rc`) aux certificats émis ensuite.

## Révocation

LibreDS garde la liste des certificats d'utilisateur émis jusqu'à leur expiration (numéro de série, compte,
empreinte de la clé ; jamais le certificat). Quand un compte est **désactivé** (départ compris),
**supprimé** ou que son **mot de passe est réinitialisé** par un administrateur, ses certificats encore
valables sont révoqués (audit `ssh.user_cert.revoke`, avec le nombre et la raison). Les serveurs reçoivent
les numéros révoqués dans leur politique (une minute au plus) ; l'agent 0.7.6 ou plus récent les écrit dans
une liste de révocation OpenSSH (KRL, `/etc/ssh/libreds_revoked.krl`, option `RevokedKeys`), que sshd relit
à chaque connexion. Un agent plus ancien ignore la liste : seule la durée de validité limite alors un
certificat. Les clés de l'autorité sont conservées quand on la désactive puis la réactive.

## Utilisateurs

Un certificat porte deux noms (principaux) : le compte seul (`emma.moreau`) et `emma.moreau@entreprise.lan`.
Il ouvre une session pour ce compte uniquement, jamais pour `root` ni pour un compte local du serveur. Les
règles d'accès (HBAC) s'appliquent comme pour un mot de passe.

### Avec libreds-cli (recommandé)

Installer `libreds-cli` : paquet du dépôt APT (`sudo apt install libreds-cli`), paquet `.rpm` ou archive de
la release GitHub pour macOS et Windows. Sous Windows, le plus simple est Mon espace, carte **Accès SSH**,
**Télécharger libreds-cli.exe** (même version que la console, servi par `GET /api/v1/account/ssh/cli/windows`) :
la carte donne les commandes PowerShell, adresse de la console comprise, qui l'installent dans
`%LOCALAPPDATA%\Programs\libreds`, demandent le premier certificat et activent le lancement à l'ouverture de
session. L'exécutable n'est pas signé : Edge ou SmartScreen peuvent demander de confirmer le téléchargement
(comparer l'empreinte SHA-256 affichée avec `Get-FileHash`). Puis :

```sh
libreds-cli ssh login --url https://sso.entreprise.fr
```

La commande crée une nouvelle clé, affiche une adresse de Mon espace avec un code (`BCDF-GHJK`) et ouvre
cette page dans le navigateur (`--no-browser` pour ne pas l'ouvrir ; sous Linux, seulement dans une session
graphique). Après validation dans le navigateur (connexion SSO et double authentification si besoin, vérification du code,
**Autoriser**), la clé et son certificat sont ajoutés à `ssh-agent` jusqu'à l'expiration du certificat.
Sans `ssh-agent` (Windows en général), ou avec `--files`, ils sont écrits dans `~/.ssh/libreds_ed25519` et
`~/.ssh/libreds_ed25519-cert.pub` :

```sh
ssh -i ~/.ssh/libreds_ed25519 emma.moreau@srv-web1.entreprise.lan
```

Sous Windows, la clé est `%USERPROFILE%\.ssh\libreds_ed25519` (`C:\Users\<compte>\.ssh\libreds_ed25519`,
affiché par `echo $env:USERPROFILE\.ssh\libreds_ed25519` dans PowerShell).

Lancer `libreds-cli` **sans sudo** : le certificat est pour le compte de l'utilisateur, et les fichiers iraient
dans le dossier de root (la commande refuse de s'exécuter sous sudo).

L'adresse (`--url`) et la CA éventuelle (`--ca-file`, CA interne de la console) sont retenues dans
`~/.config/libreds/cli.json` : les fois suivantes, `libreds-cli ssh login` suffit.

### À l'ouverture de session

```sh
libreds-cli ssh autostart
```

À chaque ouverture de session, `libreds-cli ssh login --if-needed` est lancé : s'il reste un certificat
valable plus d'une heure (dans `ssh-agent` ou à côté de la clé), rien n'est demandé ; sinon la page de
validation s'ouvre dans le navigateur et il suffit de cliquer **Autoriser** (la session SSO du navigateur est
en général déjà ouverte). Fichier créé :

| Système | Fichier |
|---|---|
| Windows | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\libreds-ssh.cmd` |
| Linux (bureau) | `~/.config/autostart/libreds-ssh.desktop` (dans un terminal) |
| macOS | `~/Library/LaunchAgents/fr.dpnac.libreds-ssh.plist` |

Lancer d'abord `libreds-cli ssh login --url …` une fois, pour que l'adresse soit retenue. Retirer :
`libreds-cli ssh autostart --remove`.

Une demande non validée expire après 10 minutes. **Refuser** dans Mon espace une demande que l'on n'a pas
lancée soi-même : elle est tracée dans l'audit (`ssh.cli_denied`).

### Avec sa propre clé

Mon espace, carte **Accès SSH**, **Avec votre clé** : coller la clé publique (`~/.ssh/id_ed25519.pub`, créée par
`ssh-keygen -t ed25519`),
**Obtenir un certificat**, puis **Télécharger** et enregistrer le fichier à côté de la clé
(`~/.ssh/id_ed25519-cert.pub`) : `ssh` l'utilise automatiquement. Clés acceptées : Ed25519, ECDSA,
clés FIDO (`sk-ssh-ed25519`, `sk-ecdsa`), RSA de 2048 bits ou plus. Les clés post-quantiques
(`ssh-mldsa…`, OpenSSH 10.7) ne sont pas encore signées : la console le dit.

Depuis OpenSSH 10.7, `ssh-keygen` sans `-t` crée une clé ECDSA P-384 : elle est acceptée, mais précisez
`-t ed25519` dans les scripts pour garder le même type partout. `libreds-cli ssh login` n'est pas concerné :
il crée lui-même sa clé Ed25519.

### Reconnaître les serveurs

```sh
libreds-cli ssh known-hosts
```

ajoute à `~/.ssh/known_hosts` la ligne `@cert-authority *.entreprise.lan ssh-ed25519 … libreds-host-ca`
(aussi affichée dans Mon espace et sur la page Autorité SSH). Les serveurs du domaine sont alors reconnus par
leur certificat d'hôte, sans question à la première connexion. Elle vaut pour les noms complets : pour se
connecter par le nom court, ajouter à `~/.ssh/config` :

```
CanonicalizeHostname yes
CanonicalDomains entreprise.lan
```

## Serveurs Linux

`libreds-agent` 0.6.0 ou plus récent, dès que l'autorité est activée (une minute au plus) :

| Fichier | Contenu |
|---|---|
| `/etc/ssh/libreds_user_ca.pub` | clé publique de l'autorité des utilisateurs |
| `/etc/ssh/sshd_config.d/libreds.conf` | `TrustedUserCAKeys`, `RevokedKeys`, `AuthorizedPrincipalsCommand`, `HostCertificate` |
| `/etc/ssh/libreds_revoked.krl` | certificats révoqués (KRL, vide si aucun ; sshd refuse toute clé si le fichier manque) |
| `/etc/ssh/libreds_host_cert.pub` | certificat de la clé d'hôte `ssh_host_ed25519_key`, valable 90 jours |

`AuthorizedPrincipalsCommand /usr/bin/libreds-agent ssh-principals %u` (lancé par sshd en `nobody`) ne
renvoie rien pour un compte de `/etc/passwd` (root, comptes locaux) : un certificat ne les ouvre jamais.
L'agent vérifie la configuration (`sshd -t`) avant de recharger `ssh`, et remet l'ancienne en cas de
refus. Le certificat d'hôte est renouvelé 30 jours avant son expiration, ou quand la clé d'hôte ou le nom du
serveur change (audit `ssh.host_cert`). Désactiver l'autorité retire ces fichiers.

Prérequis : `openssh-server` et la ligne `Include /etc/ssh/sshd_config.d/*.conf` dans `/etc/ssh/sshd_config`
(par défaut sur Debian 12 et 13, Ubuntu 22.04 et suivantes, RHEL 9). Sans elle, l'erreur est remontée dans
la console (Ordinateurs) et rien n'est écrit.

Vérifier sur un serveur :

```sh
sudo sshd -T | grep -Ei 'trustedusercakeys|revokedkeys|authorizedprincipalscommand|hostcertificate'
libreds-agent ssh-principals emma.moreau
ssh-keygen -Q -f /etc/ssh/libreds_revoked.krl emma.moreau-cert.pub   # REVOKED ou ok
```

Les ordinateurs Windows et les contrôleurs de domaine ne sont pas concernés.

## Clés publiques des comptes

LibreDS 0.10.2 garde les clés SSH publiques des comptes de l'annuaire (le schéma AD n'a pas d'attribut
`sshPublicKey`) et `libreds-agent` 0.10.2 les installe sur les serveurs Linux, que l'autorité SSH soit
activée ou non. Une personne ou un automate se connecte alors avec la clé privée correspondante, qui ne
quitte jamais sa machine.

- **Ajouter une clé** : fiche de l'utilisateur → **Clés SSH** → **Ajouter** (permission `users.write` ;
  `admins.write` pour un compte privilégié : compte lié, groupes d'administration), ou **Mon espace** →
  **Clés SSH** pour ses propres clés. On colle le contenu du fichier `.pub` (une ligne, sans option) ;
  jamais la clé privée.
- **Types acceptés** : ed25519, ECDSA (P-256, P-384, P-521), clés FIDO (`sk-ssh-ed25519@openssh.com`,
  `sk-ecdsa-sha2-nistp256@openssh.com`), RSA de 2048 bits ou plus. DSA et les certificats sont refusés,
  les clés post-quantiques (`ssh-mldsa87-p384…`) aussi pour l'instant (« clé post-quantique pas encore acceptée ») :
  créez une clé avec `ssh-keygen -t ed25519`.
  20 clés au plus par compte ; une même clé n'est enregistrée qu'une fois par compte.
- **Adresses autorisées** (option `from=` d'OpenSSH) : adresses, réseaux CIDR ou noms d'hôte
  (`*.entreprise.lan`, qui demandent `UseDNS yes` côté sshd), `!` pour exclure ; vide : depuis toute
  adresse. Modifiables ensuite, comme le nom de la clé.
- **Cycle de vie** : les clés d'un compte désactivé ou expiré sont suspendues (plus envoyées aux
  serveurs), rétablies quand il est réactivé ; celles d'un compte supprimé sont effacées. Les changements
  faits hors de LibreDS (`samba-tool`, autre console) sont rattrapés toutes les 2 minutes ; un compte
  disparu perd ses clés, pour qu'un identifiant réattribué n'en hérite pas. Une réinitialisation du mot de
  passe ne touche pas aux clés.
- **Accès** : la clé authentifie le compte ; l'ouverture de session reste décidée par les règles d'accès
  (HBAC) du serveur et par SSSD, qui refuse aussi un compte désactivé ou expiré.

Sur le serveur, l'agent écrit un fichier par compte, lu par sshd à chaque connexion (aucun redémarrage) :

| Fichier | Contenu |
|---|---|
| `/etc/ssh/libreds_authorized_keys/<nom>` | clés du compte (`root`, 0644), un fichier par nom sous lequel on peut se connecter (depuis l'agent 0.15.1) : `emma.moreau` (avec les noms courts), `emma.moreau@entreprise.lan`, `entreprise\emma.moreau` et l'UPN (`emma.moreau@entreprise.fr`) |
| `/etc/ssh/sshd_config.d/libreds.conf` | `AuthorizedKeysFile` : la valeur en place (par défaut `.ssh/authorized_keys .ssh/authorized_keys2`) suivie de `/etc/ssh/libreds_authorized_keys/%u` |

Les `~/.ssh/authorized_keys` des comptes continuent de fonctionner. Si un autre fichier de
`/etc/ssh/sshd_config.d/` lu avant `libreds.conf` définit `AuthorizedKeysFile`, sshd garderait sa valeur :
l'agent le signale dans la console au lieu d'écrire une configuration sans effet. Depuis l'agent 0.15.1, il
demande aussi à sshd (`sshd -T`), à chaque changement de sa configuration, s'il lit bien le dossier des clés :
une valeur placée dans `sshd_config` avant sa ligne `Include`, ou remise par un outil de gestion de
configuration, est signalée dans la console. Aucun fichier ne porte le nom d'un compte local (`/etc/passwd`) :
NSS lit ce fichier d'abord, les clés d'un compte de l'annuaire ouvriraient le compte local. Un nom porté par
deux comptes (l'UPN de l'un est le nom de l'autre) n'est écrit pour aucun des deux.

sshd cherche les clés sous le nom avec lequel le client se connecte : `ssh emma.moreau@serveur` et
`ssh emma.moreau@entreprise.fr@serveur` trouvent tous deux les clés du compte. Avant l'agent 0.15.1, seul le
nom court (ou `nom@domaine AD` sans noms courts) fonctionnait ; avec l'UPN, la clé était refusée et le mot de
passe demandé.

Vérifier sur un serveur :

```sh
sudo sshd -T | grep -i authorizedkeysfile
ls -l /etc/ssh/libreds_authorized_keys/
```

### Un agent ou un automate qui se connecte par clé

1. Créer un **compte de service** dans une OU de service (SSO → Comptes de service) : pas de connexion SSO,
   pas de MFA, mot de passe actif qui n'expire pas.
2. L'ajouter à un groupe, et ce groupe à une **règle d'accès** (HBAC) qui vise les serveurs concernés ;
   à une règle sudo seulement si l'agent en a besoin.
3. Sur la fiche du compte, **Clés SSH** → **Ajouter** la clé publique transmise, avec les **adresses
   autorisées** des machines d'où l'agent se connecte.
4. L'agent se connecte : `ssh -i ~/.ssh/id_ed25519 svc.deploiement@serveur.entreprise.lan`.

Pour retirer l'accès : retirer la clé, ou désactiver le compte (ses clés sont suspendues). La clé privée
reste chez l'agent : ne la demandez jamais, et ne la collez jamais dans la console.

## Audit

`ssh.settings_update`, `ssh.user_cert` (compte, origine `account` ou `cli`, empreinte de la clé, numéro de
série, expiration ; jamais le certificat), `ssh.user_cert.revoke`, `ssh.host_cert`, `ssh.cli_denied`.

Clés des comptes : `ssh_keys.add`, `ssh_keys.update`, `ssh_keys.delete` (type, empreinte, nom, adresses),
`ssh_keys.suspend_all`, `ssh_keys.restore_all`, `ssh_keys.delete_all` (avec la raison : compte désactivé,
réactivé, supprimé ou disparu), `ssh_keys.rename` (identifiant changé hors de LibreDS).

## API

| Route | Accès |
|---|---|
| `GET /api/v1/ssh/settings`, `PUT /api/v1/ssh/settings` | `devices.read`, `policies.write` |
| `GET /api/v1/ssh/ca` | public (clés publiques, ligne known_hosts) |
| `POST /api/v1/ssh/device`, `POST /api/v1/ssh/device/token` | public (libreds-cli) |
| `GET /api/v1/account/ssh`, `POST /api/v1/account/ssh/certificate` | session Mon espace |
| `GET /api/v1/account/ssh/device/{code}`, `POST …/approve`, `POST …/deny` | session Mon espace |
| `GET /api/v1/account/ssh/cli/windows` | session Mon espace (libreds-cli.exe, empreinte dans `X-Checksum-Sha256`) |
| `GET /api/v1/users/{id}/ssh-keys` | `users.read` |
| `POST /api/v1/users/{id}/ssh-keys`, `PATCH`/`DELETE …/ssh-keys/{kid}` | `users.write` (+ `admins.write` pour ajouter ou modifier sur un compte privilégié) |
| `GET`/`POST /api/v1/account/ssh-keys`, `PATCH`/`DELETE …/{id}` | session Mon espace |

Les routes publiques et celles de Mon espace sont aussi servies sur un point d'entrée réservé au SSO.

## Limites

- Pas de révocation manuelle d'un certificat isolé : désactiver le compte ou réinitialiser son mot de passe
  révoque tous ses certificats.
- Les principaux sont le nom du compte ; l'accès aux serveurs reste décidé par les règles d'accès (HBAC).
- Les contrôleurs de domaine et Windows (OpenSSH Server) ne sont pas configurés, ni pour l'autorité ni
  pour les clés des comptes.
- Les clés des comptes vont à tous les serveurs Linux inscrits (0.10.2 et plus récents) : ce sont des clés
  publiques, et l'accès reste filtré par les règles d'accès.
