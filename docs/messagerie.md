# Messagerie : mots de passe d'application avec Dovecot et Postfix

Un client de messagerie, un téléphone ou un agent qui lit une boîte en IMAP ne sait pas faire la
double authentification. Plutôt que de lui confier le mot de passe de l'annuaire, l'utilisateur (ou le
helpdesk) crée un **mot de passe d'application** : un secret par appareil ou par agent, limité à
certains usages (IMAP, POP3, SMTP, CalDAV/CardDAV), éventuellement à certains réseaux et à une durée,
révocable à tout moment sans toucher au mot de passe de l'annuaire.

## Comment LibreDS les distingue du mot de passe de l'annuaire

- Un mot de passe d'application a toujours la forme `lds_app_<identifiant>_<secret>`
  (`lds_app_` + 8 + `_` + 24 caractères). LibreDS ne stocke que l'empreinte du secret, affiché une
  seule fois à la création.
- Tout mot de passe qui commence par `lds_app_` (majuscules et espaces autour ignorés, pour une
  saisie corrigée par un téléphone) est vérifié **uniquement** dans LibreDS : il n'est jamais envoyé
  à Samba. Un mot de passe d'application faux, révoqué ou expiré ne compte donc pas dans le
  verrouillage du compte AD.
- Tout autre mot de passe est le mot de passe de l'annuaire : il n'est accepté que si le client
  d'authentification l'autorise (désactivé par défaut), et il est alors vérifié par Samba.
- Le compte doit être actif et non expiré dans l'annuaire, et le mot de passe d'application doit
  appartenir à l'utilisateur qui se connecte (identifiant, UPN, adresse e-mail ou alias).
- Les erreurs sur le mot de passe de l'annuaire sont limitées par compte et adresse (5 erreurs, puis
  une par minute) et par adresse (30 par minute) : quelqu'un ailleurs ne peut ni bloquer une personne,
  ni bloquer tout le serveur. Les mots de passe
  d'application ne sont pas limités (impossibles à deviner) : des tentatives au hasard ne bloquent
  jamais une boîte.
- Le départ en un clic et la suppression d'un compte révoquent ses mots de passe d'application ; la
  réinitialisation du mot de passe propose de les révoquer aussi (après une compromission).
- Un mot de passe d'application pour un compte d'administration (compte lié d'un administrateur de
  la console, membre de Domain Admins, Administrators…) exige le droit `admins.write` : le helpdesk
  ne peut pas en créer.

## Côté LibreDS

1. **Mots de passe d'application** : fiche de l'utilisateur, section « Mots de passe d'application »
   (droit `users.password` ; l'espace self-service des utilisateurs viendra avec la phase SSO).
   Choisissez les usages (IMAP
   seul pour un agent qui lit une boîte), les réseaux autorisés (`192.0.2.0/24`, l'adresse de l'agent)
   et une expiration.
2. **Client d'authentification** : page Mots de passe d'application → « Clients d'authentification »
   (droit `settings.write`). Un client par serveur de messagerie, avec les usages qu'il peut vérifier.
   Son jeton `lds_svc_…` n'est affiché qu'une fois ; « Renouveler le jeton » en émet un autre et
   invalide l'ancien. Cochez « Mot de passe de l'annuaire » seulement si ce serveur doit aussi
   accepter les mots de passe AD (clients sans mot de passe d'application).

Le serveur de messagerie appelle `POST /api/v1/auth/check` avec ce jeton ; LibreDS répond toujours
200 avec `ok`, la méthode (`app_password` ou `directory_password`) ou la raison du refus
(`invalid_credentials`, `usage_not_allowed`, `network_not_allowed`, `expired`, `account_disabled`,
`directory_password_not_allowed`, `rate_limited`…). Chaque vérification est journalisée par la
console (jamais le mot de passe).

## Sur le serveur de messagerie

La commande `libreds auth-check` fait le lien entre Dovecot (et Postfix, via l'authentification SASL
de Dovecot) et la console ; elle sert aussi à d'autres services PAM (voir « Autres services » plus bas). Elle ne lit ni la base ni l'annuaire : elle n'a besoin que de l'URL de la
console et du jeton du client d'authentification.

Si Dovecot tourne sur une autre machine que la console, copiez-y le binaire (programme Go autonome,
sans dépendance) plutôt que d'installer le paquet `libreds`, qui crée une base et un service :

```sh
sudo install -m 755 libreds /usr/local/bin/libreds   # copié depuis /usr/bin/libreds de la console
```

Configuration `/etc/libreds/auth-check.conf` :

```ini
# URL de la console (https://, ou http:// sur la boucle locale seulement)
url = https://console.example.org
# Fichier du jeton lds_svc_… du client d'authentification
token_file = /etc/libreds/auth-check.token
# CA interne de LibreDS (/var/lib/libreds/tls/ca.crt de la console), si l'URL n'a pas de
# certificat public
ca_file = /etc/libreds/ca.crt
# Nom des comptes pour Dovecot (ses boîtes) : mail (défaut), login ou upn
username = mail
# Service Dovecot ou PAM → usage LibreDS (défaut : celui-ci ; le préfixe libreds- est ignoré)
services = imap:imap, pop3:pop3, smtp:smtp, submission:smtp
# Délai maximal d'une vérification (défaut 5s)
timeout = 5s
```

**Nom de connexion.** Une personne peut se connecter avec son identifiant, son UPN, son adresse ou un
alias ; LibreDS vérifie le compte, puis Dovecot reçoit le nom choisi par `username` :

- avec checkpassword (Dovecot 2.3), `auth-check` renomme la connexion : une boîte n'est jamais ouverte
  sous le nom d'un alias (qui pourrait être l'ancienne adresse d'un collègue) ;
- avec PAM (Dovecot 2.4), qui ne peut pas renommer, seul ce nom est accepté (l'adresse e-mail avec
  `username = mail`) : les autres sont refusés, avec la raison dans le journal.

Gardez le `userdb` de Dovecot sur le même nom (`%{user}` / `%u`).

Le jeton ne doit être lisible que par root et Dovecot. `auth-check` refuse un jeton lisible par tous, et
une configuration, un jeton ou une CA modifiables par d'autres utilisateurs (qui pourraient envoyer les
mots de passe ailleurs) ; il ne suit pas les redirections HTTP :

```sh
sudo install -m 640 -g dovecot /dev/null /etc/libreds/auth-check.token
sudoedit /etc/libreds/auth-check.token   # collez le jeton affiché par la console
```

Les usages viennent du service Dovecot, d'après `services` : `imap`, `pop3`, `smtp` (Postfix) et
`submission` (SMTP) par défaut. Les services absents de la liste (`lmtp`, `sieve`…) sont refusés.
L'option `-usage imap` impose l'usage quel que soit le service.

### Limite mémoire de Dovecot

`auth-check` est un programme Go : au démarrage, il réserve environ 1,5 Go d'espace d'adressage
**virtuel** (il n'en utilise réellement que quelques Mo). Dovecot limite ses processus d'authentification
à 256 Mo par défaut (`default_vsz_limit`), ce qui fait échouer le programme avec
`fatal error: failed to reserve page summary memory`. Relevez la limite du processus qui le lance
(`auth` pour checkpassword, `auth-worker` pour PAM) :

```
service auth-worker {
  vsz_limit = 2G
}
```

### Dovecot 2.4 (Debian 13) : PAM

Dovecot 2.4 n'a plus de pilote checkpassword : on passe par PAM et `pam_exec`, fourni par
`libpam-modules` (installé par défaut). Un fichier PAM par service :

```sh
for s in imap pop3 smtp submission; do
sudo tee /etc/pam.d/libreds-$s >/dev/null <<'EOF'
auth    required  pam_exec.so expose_authtok quiet /usr/local/bin/libreds auth-check
account required  pam_permit.so
EOF
done
```

Ne créez que les fichiers des services à ouvrir : un service sans fichier tombe sur la pile PAM
`other`, qui refuse. `/etc/dovecot/conf.d/auth-libreds.conf.ext` (incluse à la place de
`auth-system.conf.ext` dans `10-auth.conf`) :

```
passdb pam {
  passdb_pam_service_name = libreds-%{protocol}
}

userdb static {
  fields {
    uid = vmail
    gid = vmail
    home = /var/vmail/%{user}
  }
}

service auth-worker {
  vsz_limit = 2G
}
```

Adaptez le `userdb` à votre stockage (comptes `vmail`, ou `userdb ldap` contre l'annuaire). La
syntaxe de Dovecot 2.4 diffère de la 2.3 : vérifiez la configuration avec `doveconf -n`.

### Dovecot 2.3 (Debian 12) : checkpassword ou PAM

checkpassword (le plus simple) :

```
passdb {
  driver = checkpassword
  args = /usr/local/bin/libreds auth-check
}

userdb {
  driver = static
  args = uid=vmail gid=vmail home=/var/vmail/%u
}

service auth {
  vsz_limit = 2G
}
```

Dovecot ajoute lui-même le programme de réponse (`checkpassword-reply`) aux arguments ; `auth-check`
l'exécute quand la connexion est acceptée. Pour PAM en 2.3 : `passdb { driver = pam args = libreds-%s }`
avec les mêmes fichiers `/etc/pam.d/libreds-*` et `service auth-worker { vsz_limit = 2G }`.

### Postfix

Postfix délègue l'authentification SMTP à Dovecot (service `smtp`, usage SMTP) :

```
# /etc/postfix/main.cf
smtpd_sasl_type = dovecot
smtpd_sasl_path = private/auth
smtpd_sasl_auth_enable = yes
```

```
# Dovecot
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
```

N'acceptez l'authentification que sur des connexions chiffrées (`smtpd_tls_auth_only = yes`, port 587
ou 465).

### Vérifier

```sh
sudo doveadm auth test -x service=imap -x rip=192.0.2.10 c.martin
```

`doveadm` demande le mot de passe (il n'apparaît pas dans l'historique du shell). En cas de refus, la
raison donnée par LibreDS est journalisée, par exemple
`libreds auth-check: refused user="c.martin" usage=imap reason=usage_not_allowed` : dans le journal de
Dovecot avec checkpassword, dans le journal système avec PAM (`journalctl -t libreds-auth-check`,
`pam_exec` ne transmet pas la sortie du programme). La console journalise aussi chaque vérification.
Un échec temporaire (« temp_fail » avec checkpassword) signale trop d'erreurs récentes (`rate_limited`), une console injoignable, un jeton révoqué
ou une configuration invalide, avec sa cause dans le même journal. Tous les mots de passe refusés sans
aucune ligne `libreds-auth-check` : le programme ne démarre pas, vérifiez `vsz_limit` (plus haut) et le
chemin du programme dans les fichiers PAM.

## Alias d'adresse

Un utilisateur ou un groupe de diffusion peut recevoir sur plusieurs adresses : son adresse principale
(attribut `mail`) et des **alias** (Console → **Utilisateurs** ou **Groupes** → *Modifier*, champ *Alias*,
une adresse par ligne ou séparées par des virgules, 50 au plus). LibreDS les range comme Exchange et
Microsoft 365, dans l'attribut `proxyAddresses` de l'annuaire :

```
mail: c.martin@entreprise.fr
proxyAddresses: SMTP:c.martin@entreprise.fr
proxyAddresses: smtp:compta@entreprise.fr
proxyAddresses: smtp:factures@entreprise.fr
```

- `SMTP:` (majuscules) marque l'adresse principale, `smtp:` (minuscules) chaque alias. Les autres valeurs
  (`X500:`, `SIP:`…) sont gardées telles quelles.
- Une adresse n'appartient qu'à un seul objet : LibreDS refuse un alias déjà utilisé comme adresse
  principale, alias ou UPN d'un autre utilisateur ou groupe (« déjà utilisée »).
- Un alias demande une adresse principale ; un groupe de sécurité sans adresse n'en a pas.
- Changer d'adresse principale : mettre l'ancienne dans les alias pour continuer à la recevoir.
- Les adresses d'un compte privilégié (compte lié, groupes d'administration) ne changent qu'avec la
  permission `admins.write`.
- Un alias désigne aussi le compte à la connexion (console, SSO, `libreds auth-check`).

### Postfix : livrer les alias

Postfix lit les alias dans l'annuaire par LDAP (`postfix-ldap`), avec un compte de service en lecture
seule (OU de service : pas de MFA ni de connexion SSO) :

```
# /etc/postfix/main.cf
virtual_alias_maps = ldap:/etc/postfix/ldap-alias.cf, ldap:/etc/postfix/ldap-groupes.cf
```

```
# /etc/postfix/ldap-alias.cf : alias d'un utilisateur → son adresse principale
server_host = ldaps://dc1.entreprise.lan
version = 3
tls_ca_cert_file = /etc/postfix/libreds-ca.crt
bind = yes
bind_dn = CN=postfix,OU=Services,DC=entreprise,DC=lan
bind_pw = …
search_base = DC=entreprise,DC=lan
query_filter = (&(objectClass=user)(proxyAddresses=smtp:%s)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))
result_attribute = mail
```

```
# /etc/postfix/ldap-groupes.cf : adresse ou alias d'un groupe → adresses de ses membres
server_host = ldaps://dc1.entreprise.lan
version = 3
tls_ca_cert_file = /etc/postfix/libreds-ca.crt
bind = yes
bind_dn = CN=postfix,OU=Services,DC=entreprise,DC=lan
bind_pw = …
search_base = DC=entreprise,DC=lan
query_filter = (&(objectClass=group)(|(mail=%s)(proxyAddresses=smtp:%s)))
special_result_attribute = member
leaf_result_attribute = mail
```

La recherche `proxyAddresses` ne tient pas compte de la casse. L'adresse principale d'un utilisateur se
retrouve elle-même (`SMTP:`) : Postfix la garde. Rendez les fichiers lisibles par Postfix seulement
(`chmod 640`, groupe `postfix`) : ils contiennent un mot de passe. Vérifier :

```sh
postmap -q factures@entreprise.fr ldap:/etc/postfix/ldap-alias.cf
```

## Autres services (PAM)

`auth-check` n'est pas propre à la messagerie : tout logiciel qui authentifie par PAM (serveur FTP,
Apache avec `mod_authnz_pam`…) peut vérifier ses connexions auprès de LibreDS de la même façon. Un
fichier PAM pour le service, et sa correspondance dans `services` :

```sh
sudo tee /etc/pam.d/vsftpd >/dev/null <<'FIN'
auth    required  pam_exec.so expose_authtok quiet /usr/local/bin/libreds auth-check
account required  pam_permit.so
FIN
```

```ini
# /etc/libreds/auth-check.conf
username = login
services = vsftpd:ftp
```

Le service doit exécuter `auth-check` en root, ou sous un utilisateur qui peut lire le jeton
(groupe du fichier). La console ne connaît aujourd'hui que les usages `imap`, `pop3`, `smtp` et `dav` :
un autre usage est refusé (`unknown_usage` dans le journal) tant qu'il n'a pas été ajouté à LibreDS.
SSH, VPN et Wi-Fi ne passent pas par là : certificats SSH (autorité SSH) et RADIUS sont prévus dans
la feuille de route.

## Exemple : un agent qui lit une boîte en IMAP

1. Fiche de l'utilisateur → Mots de passe d'application → « Nouveau » : nom « Agent de tri »,
   usage IMAP seulement, réseau `192.0.2.10/32` (l'adresse de l'agent), expiration 90 jours.
2. Copiez le mot de passe affiché (une seule fois) dans le coffre de secrets de l'agent.
3. L'agent se connecte en IMAPS avec l'identifiant de l'utilisateur et ce mot de passe. Il ne peut ni
   envoyer de courriel (pas d'usage SMTP), ni se connecter depuis une autre adresse, ni utiliser ce
   secret pour ouvrir une session Windows ou la console.
4. Pour couper l'accès : « Révoquer » ; le mot de passe de l'annuaire de l'utilisateur ne change pas.
