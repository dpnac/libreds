# LibreDS 0.7.6 — notes de version

Version de durcissement : points de priorité 3 de l'audit de sécurité de la 0.7.1, verrouillage de la
console revu, révocation des certificats SSH et protection BlastRADIUS.

## Connexion à la console

- Les mauvais mots de passe ne **verrouillent plus le compte pour tout le monde** (un tiers pouvait
  empêcher un administrateur de se connecter). Ils sont comptés par **nom saisi et adresse** (IPv6 : /64) :
  - chaque échec retarde l'essai suivant (1 s, 2 s, 4 s… jusqu'à 1 min) ;
  - `max_failures` échecs (10 par défaut) bloquent **cette adresse** pendant `lockout_duration` (15 min) ;
  - 50 échecs en une heure, toutes adresses confondues, bloquent le nom partout pendant `lockout_duration`.
- Un essai refusé reçoit `429 login_throttled` (en-tête `Retry-After`) avant toute vérification du mot de
  passe ; un nom inconnu reçoit les mêmes réponses.
- La réinitialisation du mot de passe par un administrateur lève les blocages. Le verrouillage après des
  codes MFA faux (0.7.3) est inchangé.

## Authentification unique (SSO)

- **Déconnexion** : une demande de déconnexion sans `id_token_hint` (lien envoyé par un tiers, par exemple)
  demande une confirmation à l'utilisateur (« Se déconnecter » / « Rester connecté »).
- **Remplacer l'application d'authentification** ou **régénérer les codes de secours** (console et Mon
  espace) demande un code du facteur actuel ; les codes faux comptent, et trop de codes faux ferment la
  session.
- La session SSO reçoit un **nouveau secret** à chaque changement d'étape (mot de passe, MFA,
  enrôlement) : un cookie posé par un tiers avant la connexion ne sert plus à rien.

## Autorité SSH

- **Extensions des certificats d'utilisateur** réglables (page Autorité SSH) : terminal, transfert de
  l'agent et transfert de ports (activés par défaut), transfert X11 et `~/.ssh/rc` (désactivés par défaut).
- **Révocation** : désactiver, supprimer un compte ou réinitialiser son mot de passe (départ en un clic
  compris) révoque ses certificats encore valides (audit `ssh.user_cert.revoke`). La liste est poussée aux
  serveurs Linux : l'agent écrit `/etc/ssh/libreds_revoked.krl` (format KRL d'OpenSSH) et `RevokedKeys`
  dans la configuration de `sshd`, en une minute au plus. Détails dans [ssh.md](ssh.md#révocation).

## RADIUS

- **BlastRADIUS** (CVE-2024-3596) : nouvelle option par client « Exiger Message-Authenticator », cochée
  pour les nouveaux clients. Les clients existants gardent le mode `auto` de FreeRADIUS (exigé dès qu'il a
  été reçu une fois) et sont signalés dans la console : cocher l'option une fois l'équipement vérifié.
  Tous les clients refusent un `Proxy-State` sans `Message-Authenticator`. Voir [radius.md](radius.md#clients-radius).
- Les secrets partagés RADIUS et TACACS+ refusent `$` (FreeRADIUS l'interprète) ; les secrets existants
  sans `${` ni `$ENV{` restent acceptés par le compagnon.
- Le compagnon ne suit plus aucun lien symbolique dans les dossiers de FreeRADIUS (fichiers remplacés par
  un fichier temporaire neuf, propriétaire et droits posés sur le fichier ouvert).

## Divers

- Les agents et les compagnons n'acceptent `http://` pour l'adresse de la console qu'en boucle locale.
- Fournisseur DNS PowerDNS : l'adresse de l'API doit être en `https` (`http` en boucle locale seulement) et
  changer d'adresse demande de ressaisir la clé d'API (`required_again`).
- Création du domaine : le mot de passe d'`Administrator` ne passe plus en argument de `samba-tool` (visible
  dans la liste des processus) ; il est posé par l'entrée standard après la création.
- `master.key` doit être un fichier ordinaire appartenant à l'utilisateur du service, sans droits pour le
  groupe ni les autres ; sinon la console refuse de démarrer et indique la commande à lancer
  (`chmod 600`, `chown libreds:`).

## Mise à jour

Sur le contrôleur principal, puis sur le réplica, et sur les serveurs Linux (agent) :

```sh
sudo apt update && sudo apt upgrade
```

Migrations :

- `0031` : tables `login_throttle` et `login_failures` ; les verrous de compte posés par des mots de passe
  faux sont levés (ceux posés par des codes MFA faux restent) ;
- `0032` : réglages des extensions SSH, table `ssh_user_certs` (seuls les certificats émis à partir de la
  0.7.6 peuvent être révoqués) ;
- `0033` : option `require_message_authenticator` des clients RADIUS (désactivée pour les clients existants).

Avant la mise à jour, vérifier les droits de la clé maîtresse :

```sh
sudo ls -l /var/lib/libreds/master.key   # attendu : -rw------- libreds libreds
```
