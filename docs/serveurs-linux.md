# Serveurs Linux joints au domaine (libreds-agent)

Le paquet `libreds-agent` joint un serveur Debian ou Ubuntu au domaine Active Directory avec un **jeton**
créé dans la console : aucun mot de passe d'administrateur du domaine n'est saisi sur le serveur. L'agent
reste ensuite actif et applique les règles définies dans LibreDS :

- **Règles d'accès (HBAC)** : groupes de l'annuaire autorisés à ouvrir une session (SSH, console) ;
- **Règles sudo** : groupes autorisés à lancer toute commande en root, avec leur mot de passe ou sans
  (case « Sans mot de passe ») ;
- **Élévation temporaire** (agent 0.11.0) : `sudo` vers root pour quelques heures, demandé dans Mon espace
  et approuvé dans la console ([elevation.md](elevation.md)) ;
- **Noms courts** (page Ordinateurs, activé par défaut) : `p.martin` plutôt que
  `p.martin@entreprise.lan`, dossier `/home/p.martin`.

Une modification dans la console arrive sur les serveurs en une minute au plus ; une modification locale
des fichiers gérés est corrigée à la synchronisation suivante.

## Prérequis

- Conçu pour Debian 12 ou 13 et Ubuntu 22.04 ou 24.04 ; les distributions RPM ont un paquet, non encore
  testé.
- Nom d'hôte de 15 caractères au plus (lettres, chiffres, tirets) : il devient le nom du compte
  d'ordinateur. Deux serveurs ne peuvent pas porter le même nom.
- Accès réseau du serveur :

  | Vers | Ports |
  |---|---|
  | Console LibreDS | 443/tcp (ou le port de `http.public_url`) |
  | Contrôleurs de domaine | 53 (DNS), 88 (Kerberos), 123/udp (NTP), 389 (LDAP), 464 (mot de passe Kerberos), 3268 (catalogue global) |

## Joindre un serveur

1. Console → **Appareils → Ordinateurs → Ajouter un ordinateur** (onglet Linux) : nom du jeton, validité (1 h à 30 jours),
   nombre de serveurs qu'il peut inscrire, unité d'organisation des comptes d'ordinateur (par défaut
   `CN=Computers`). Le jeton n'est affiché qu'une fois, avec les commandes à copier.
2. Sur le serveur, installer l'agent depuis le dépôt LibreDS (mêmes commandes que pour `libreds-dc`,
   paquet `libreds-agent`).
3. Lancer la commande affichée :

   ```sh
   sudo libreds-agent join --url https://libreds.example.org --token lds_enr_…
   ```

   Avec une console à certificat interne, la commande contient `--ca-sha256` : l'agent n'accepte que la
   CA dont l'empreinte est donnée. Le jeton peut aussi être passé par la variable
   `LIBREDS_AGENT_TOKEN`.

   Si le nom de la console est dans le domaine AD (par exemple `libreds.entreprise.lan`), seuls les
   contrôleurs le connaissent, et le serveur ne les interroge qu'une fois joint : la commande contient
   alors `--dns ADRESSE_DU_CONTRÔLEUR`. L'agent ne s'en sert que si le DNS du système ne trouve pas
   le nom de la console (message `no such host`), et ne change rien d'autre à la résolution.

L'agent :

1. inscrit le serveur auprès de LibreDS, qui crée son compte d'ordinateur avec un mot de passe à usage
   unique et lui remet un secret propre (`/var/lib/libreds-agent/state.json`, lisible par root seul) ;
2. confie les noms du domaine aux contrôleurs : avec systemd-resolved, seules les requêtes du domaine
   leur sont envoyées (`/etc/systemd/resolved.conf.d/libreds.conf`, `Domains=~domaine`) ; sinon
   `/etc/resolv.conf` est réécrit : les contrôleurs d'abord (ils relaient les autres noms), puis l'un des
   serveurs DNS d'origine en secours (voir [Serveur derrière un VPN](#serveur-derrière-un-vpn)). `--no-dns`
   laisse la résolution telle quelle, si le domaine est déjà résolu par les contrôleurs ;
3. synchronise l'horloge sur les contrôleurs (`/etc/chrony/conf.d/libreds.conf`) : Kerberos refuse un
   écart de plus de cinq minutes. `--no-ntp` laisse l'horloge telle quelle ;
4. écrit `/etc/krb5.conf` et le nom complet de l'ordinateur dans `/etc/hosts` (voir plus bas), puis joint le domaine avec `adcli` en se connectant **comme compte
   d'ordinateur** avec le mot de passe à usage unique (lu sur l'entrée standard, jamais en argument) ;
   adcli le remplace aussitôt par un mot de passe aléatoire que seul le serveur connaît
   (`/etc/krb5.keytab`) ;
5. écrit `/etc/sssd/sssd.conf`, `/etc/sudoers.d/libreds` (vérifié par `visudo` avant d'être mis en
   place), active la création des dossiers personnels (`pam-auth-update --enable mkhomedir`) ;
6. démarre le service `libreds-agent`, qui se synchronise chaque minute.

Avec le certificat automatique de la console (autorité interne de LibreDS), l'agent installe aussi
cette autorité dans le magasin de confiance du système : `/usr/local/share/ca-certificates/libreds-….crt`
puis `update-ca-certificates` (Debian, Ubuntu), ou `/etc/pki/ca-trust/source/anchors/` puis
`update-ca-trust extract` (famille Red Hat). curl, apt, les navigateurs qui suivent le magasin du système
reconnaissent alors la console et les points d'entrée internes. Seuls les fichiers `libreds-*.crt` sont
gérés : l'agent retire ceux qui ne sont plus dans la politique, jamais les autres.

Les fichiers trouvés avant le premier passage de l'agent sont gardés avec le suffixe `.libreds-orig`.
Chaque fichier géré commence par `# Managed by libreds-agent`.

Si la jonction échoue (horloge, réseau), corriger la cause puis relancer `sudo libreds-agent join` :
l'agent reprend sans nouveau jeton. L'erreur est aussi affichée dans la console.

### Être prévenu quand l'ordinateur est prêt

À la création du jeton, cocher **Prévenir par e-mail quand un ordinateur est prêt** et donner une adresse
(par défaut celle de l'administrateur connecté). Pour chaque ordinateur inscrit avec ce jeton, LibreDS envoie :

- un e-mail « *NOM* a rejoint le domaine » quand l'agent a appliqué sa politique sans erreur (nom complet,
  système, adresses, unité d'organisation, jeton, dates, lien vers la console) ;
- un e-mail « *NOM* : enrôlement en erreur » à la première erreur signalée par l'agent, avec le message ;
  le redémarrage qui termine la jonction d'un ordinateur Windows n'est pas une erreur.

Chaque e-mail part une seule fois par ordinateur. L'envoi passe par **Envoi d'e-mails** (à configurer
d'abord) et figure dans l'audit (`device.notify`, réussi ou non, avec l'adresse). Le lien vers la console
utilise `http.public_url` ; sans ce réglage, l'e-mail n'en contient pas.

Aucun e-mail et aucune entrée `device.notify` dans l'audit : l'envoi n'a pas été tenté. Soit le jeton
n'avait pas d'adresse (la liste des jetons affiche « Prévient … » ; l'adresse ne s'ajoute pas après coup),
soit l'ordinateur n'a pas encore appliqué sa politique sans erreur (colonne **Règles** « Appliquées » dans Ordinateurs ; un
ordinateur Windows doit d'abord redémarrer).

### Inscription par un script ou un agent IA

Un script (ou un agent IA) qui crée lui-même les jetons utilise un **compte de service**, jamais un compte de
l'annuaire : la connexion à la console exige la double authentification, et les comptes des OU de service
n'ont pas accès au SSO.

1. Console → **SSO & applications → Comptes de service → + Compte de service** : un nom (par exemple
   `inscription-serveurs`) et la seule portée **`devices.enroll`**. Elle permet de créer et de révoquer des
   jetons d'inscription, sans lire, modifier ni supprimer les ordinateurs (`devices.write` le permet, et
   l'inclut). Copier le **Client ID** (`svc-inscription-serveurs` : le nom précédé de `svc-`, pas le nom
   lui-même) et le secret, affiché une seule fois, dans le coffre du script.
2. Le script obtient un jeton d'accès (valable 1 h) sur le nom de la **console**, celui que les serveurs
   joindront ensuite ; `printf … | curl -K -` évite que le secret apparaisse dans la liste des processus :

   ```bash
   LIBREDS=https://libreds.entreprise.fr
   TOKEN=$(printf 'user = "%s:%s"\n' "$CLIENT_ID" "$CLIENT_SECRET" |
     curl -fsS -K - -d grant_type=client_credentials -d scope=devices.enroll "$LIBREDS/oauth2/token" |
     jq -r .access_token)
   ```

3. Il crée un jeton d'inscription à usage unique et court (`ou` : DN de l'unité d'organisation, vide pour
   `CN=Computers` ; `notify_email` facultatif) :

   ```bash
   RESP=$(printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" |
     curl -fsS -K - -H 'Content-Type: application/json' \
       -d '{"name":"srv-web-03","ou":"","expires_in_hours":1,"uses":1}' "$LIBREDS/api/v1/devices/tokens")
   ```

   La réponse donne `value` (le jeton `lds_enr_…`, renvoyé une seule fois : ne jamais le journaliser),
   `url`, et selon la console `ca_sha256` et `dns`.
4. Sur le serveur, en root, après installation de `libreds-agent` :

   ```bash
   libreds-agent join --url "$URL" --token "$ENR" ${CA:+--ca-sha256 "$CA"} ${DNS:+--dns "$DNS"}
   ```

Un jeton inutilisé se révoque par `DELETE /api/v1/devices/tokens/{id}` (`token.id` de la réponse). L'audit
note la création et la révocation sous le nom du compte de service ; **Révoquer** le compte de service
invalide ses jetons d'accès (les jetons d'inscription déjà créés restent valables jusqu'à leur échéance).
Erreur `invalid_client` au point de jeton : Client ID ou secret faux (le Client ID commence par `svc-`).

## Règles

Après l'installation, deux règles existent :

- règle d'accès « Administrateurs du domaine » : `Domain Admins` sur tous les serveurs ;
- règle sudo « Administrateurs du domaine » : `Domain Admins` sur tous les serveurs, **avec** mot de passe.

Pour que les administrateurs utilisent sudo sans mot de passe, cocher « Sans mot de passe » sur cette
règle (ou en créer une limitée à certains serveurs). Un serveur auquel aucune règle d'accès ne
s'applique n'accepte **aucun** compte du domaine (`access_provider = deny`) ; les comptes locaux, dont
root, ne sont pas concernés.

Les groupes sont désignés par leur nom dans l'annuaire (lettres, chiffres, espaces et `. _ -`) ; un
membre d'un groupe imbriqué est pris en compte (SSSD résout l'imbrication). Une règle sudo donne
toutes les commandes (`ALL`) ; il faut aussi une règle d'accès pour ouvrir la session.

## Contrôleurs de domaine

Les règles sudo qui visent « Tous les ordinateurs » s'appliquent aussi aux contrôleurs de domaine : le
compagnon `libreds-dc` les écrit dans `/etc/sudoers.d/libreds-dc` (vérifié par `visudo`, retiré quand
aucune règle ne s'applique) et se met à jour chaque minute. Sur un contrôleur, les comptes gardent le
préfixe du domaine (`ENTREPRISE\p.martin`, noms de winbind) et seuls les membres de Domain Admins
ouvrent une session ; les règles d'accès (HBAC) et les noms courts ne s'y appliquent pas. Une erreur
(sudo absent, règle refusée par `visudo`) apparaît dans la santé du contrôleur.

```sh
sudo -l -U 'ENTREPRISE\p.martin'   # sur un contrôleur
```

## Vérifier sur un serveur

```sh
sudo libreds-agent status          # domaine, ordinateur, révision des règles
systemctl status libreds-agent sssd
id p.martin                        # compte et groupes vus par SSSD
sudo -l -U p.martin                # droits sudo
ls /usr/local/share/ca-certificates/libreds-*   # autorité interne de LibreDS
journalctl -u libreds-agent -n 50
```

La page **Ordinateurs** indique pour chaque serveur, dans la colonne **Règles** : « Appliquées » (règles
actuelles appliquées ; « À jour » avant la 0.23.1),
« En attente » (prochaine synchronisation), « Injoignable » (pas de contact depuis 10 minutes),
« Jonction non terminée » (la commande `join` s'est arrêtée avant la fin : la relancer) ou « Erreur »
avec le message de l'agent.

## Serveur derrière un VPN

Un serveur qui ne joint les contrôleurs que par un VPN doit continuer à démarrer et à remonter son VPN
quand celui-ci est coupé. Depuis l'agent 0.8.2 :

- **le nom de l'ordinateur est dans `/etc/hosts`** : à la jonction puis à chaque synchronisation, l'agent
  vérifie qu'une ligne donne le nom complet (`serveur.entreprise.lan`). Sinon, il remplace la ligne
  `127.0.1.1` (sous Debian, réservée au nom de la machine) par `127.0.1.1 serveur.entreprise.lan serveur`,
  marquée `# libreds-agent` ; les autres lignes ne changent pas et le fichier d'origine est gardé en
  `/etc/hosts.libreds-orig`. Sans cette ligne, SSSD cherche ce nom dans le DNS en démarrant ; si les
  contrôleurs ne répondent pas, il dépasse son délai et ne démarre plus (`Failed to start sssd.service`,
  `Failed to connect to backend server` dans `/var/log/sssd/sssd_nss.log`). C'est le cas d'une machine
  clonée depuis un modèle, dont `/etc/hosts` porte encore le nom du modèle ;
- **un serveur DNS de secours** : sans systemd-resolved, `/etc/resolv.conf` contient jusqu'à deux
  contrôleurs, puis le premier serveur DNS d'origine (lu dans `/etc/resolv.conf.libreds-orig`), avec
  `options timeout:1 attempts:2`. Le système ne s'adresse au serveur de secours que si aucun contrôleur ne
  répond, jamais après une réponse négative : tant qu'un contrôleur répond, rien ne change. VPN coupé, les
  noms publics (dont celui du serveur VPN) restent résolus, en une à deux secondes de plus. Le serveur de
  secours reçoit alors aussi les noms du domaine, qu'il ne connaît pas ; l'identité des contrôleurs reste
  vérifiée par Kerberos (clé de l'ordinateur), pas par le DNS.

Avec systemd-resolved, seuls les noms du domaine vont aux contrôleurs : rien à faire.

Réparer un serveur 0.8.1 qui ne démarre plus SSSD : ouvrir une session root sur sa console (mot de passe
[LAPS](laps.md)) ou démarrer avec `init=/bin/bash` ajouté à la ligne `linux` de GRUB, puis corriger la
ligne `127.0.1.1` de `/etc/hosts` avec le nom donné par `/etc/hostname` et redémarrer. La mise à jour de
l'agent fait le reste.

## Mot de passe root (LAPS)

Depuis l'agent 0.5.0, le mot de passe de `root` peut être géré par LibreDS : voir [laps.md](laps.md).

## Certificats SSH

Avec l'[autorité SSH](ssh.md) activée, l'agent 0.6.0 configure sshd pour accepter les certificats des comptes
de l'annuaire et installe le certificat d'hôte du serveur.

## Clés SSH des comptes

Depuis l'agent 0.10.2, les clés publiques enregistrées sur la fiche des comptes (ou dans Mon espace) sont
écrites dans `/etc/ssh/libreds_authorized_keys/<nom>` (un fichier par forme du nom : court, `nom@domaine`,
`DOMAINE\nom`, UPN) et ajoutées à `AuthorizedKeysFile` : un compte,
y compris un compte de service pour un agent ou un automate, se connecte par clé là où les règles d'accès
l'autorisent. Voir [ssh.md](ssh.md#clés-publiques-des-comptes).

## Mot de passe SSH

Depuis l'agent 0.11.2, la page Ordinateurs indique sous le système si le serveur SSH accepte les mots de
passe (« Mot de passe SSH : autorisé » ou « refusé »). L'agent le lit à chaque synchronisation dans la
configuration effective de sshd (`sshd -T`, hors blocs `Match`) : `PasswordAuthentication`, ou
`KbdInteractiveAuthentication` avec `UsePAM`. LibreDS ne change pas ce réglage.

Les images cloud de Debian (cloud-init) refusent les mots de passe : les comptes de l'annuaire se connectent
alors par [certificat](ssh.md) ou par [clé](#clés-ssh-des-comptes). Pour accepter les mots de passe, ajouter un
fichier lu avant les autres (sshd garde la première valeur lue) :

```sh
echo 'PasswordAuthentication yes' | sudo tee /etc/ssh/sshd_config.d/10-password.conf
sudo sshd -t && sudo systemctl reload ssh
```

ou `ssh_pwauth: true` dans la configuration cloud-init des nouveaux serveurs. Tout compte qui a un mot de
passe peut alors se connecter ainsi, comptes locaux compris (les règles d'accès s'appliquent aux comptes de
l'annuaire).

## Élévation temporaire

Depuis l'agent 0.11.0, une élévation approuvée ajoute à `/etc/sudoers.d/libreds` une ligne pour le compte
avec `NOTAFTER` : `sudo` la refuse lui-même après l'heure de fin, même si l'agent est arrêté, et l'agent
retire la ligne ensuite, sans attendre la console (avec sudo-rs, qui ignore `NOTAFTER`, c'est l'agent seul qui
la retire). Voir [elevation.md](elevation.md).

## Mettre à jour l'agent

Depuis la 0.23.0, l'agent se met à jour lui-même depuis les sources APT du serveur quand la console le lui
demande (page **Mises à jour**, section **Agents des ordinateurs** : voir
[mises-a-jour.md](mises-a-jour.md#agents-des-ordinateurs)). Un agent antérieur à 0.23.0 doit être mis à
jour une fois à la main :

```sh
sudo apt update && sudo apt install --only-upgrade libreds-agent
```

Depuis la 0.5.1, le paquet redémarre l'agent ; avant (mise à jour vers la 0.5.1 comprise), le
redémarrer : `sudo systemctl restart libreds-agent`.

La page **Ordinateurs** (0.23.1) affiche, dans la colonne **Agent**, la version de l'agent en cours
d'exécution et son état par rapport à la console : **À jour**, **À mettre à jour** (lien **Mettre à jour…**
avec la commande pour un agent antérieur à 0.23.0), **Mise à jour en cours**, **Mise à jour en échec** ou
**Plus récent** (la console est à mettre à jour). La colonne **Règles** dit si les règles sont appliquées.

## Retirer un serveur

**Supprimer** dans la console supprime son compte d'ordinateur : plus aucun compte du domaine ne peut s'y
connecter et l'agent est refusé. Pour le réinscrire (réinstallation) : supprimer
`/var/lib/libreds-agent/state.json` sur le serveur puis relancer `libreds-agent join` avec un nouveau
jeton.

## Limites

- Les règles sudo sont écrites par l'agent dans `/etc/sudoers.d/libreds`. Depuis l'agent 0.15.1, SSSD ne lit
  plus de règles sudo dans l'annuaire (`sudo_provider = none`) : sans cela, quiconque peut créer un objet
  `sudoRole` dans une partie de l'annuaire pourrait se donner des droits sudo sur les serveurs.
- Si SSSD ne redémarre pas après un changement de configuration, l'agent applique tout de même les règles
  sudo et les clés SSH, signale l'erreur dans la console et réessaie à la synchronisation suivante.
- Les règles visent des groupes ; pas encore d'utilisateurs isolés ni de groupes de serveurs.
- Ordinateurs Windows : voir [ordinateurs-windows.md](ordinateurs-windows.md).
- Sur les contrôleurs, seules les règles sudo « Tous les ordinateurs » s'appliquent ; une règle limitée à
  des serveurs choisis ne vise que des serveurs inscrits par `libreds-agent`.
