# Sauvegarde et restauration

Depuis la 0.10.0, LibreDS fait lui-même ses sauvegardes (page **Administration → Sauvegardes**) :
une archive par jour, chiffrée pour vos clés publiques, vérifiée avant d'être chiffrée, gardée sur le
serveur et copiée vers une ou plusieurs destinations (dossier, SFTP, S3, SMB, WebDAV).

## Contenu d'une archive

| Partie | Contenu | Sans elle |
|---|---|---|
| `database.dump` | base PostgreSQL `libreds` en entier (`pg_dump --format=custom`), schéma `hydra` du SSO compris | tout est perdu |
| `files/etc/libreds/…` | `libreds.yaml` (et, sur un serveur de messagerie, `auth-check.*`) | configuration à refaire |
| `files/var/lib/libreds/…` | `master.key` (clé maîtresse), `tls/` (autorité interne, certificats publics) | secrets scellés illisibles (TOTP, identifiants de l'annuaire, des fournisseurs DNS, des destinations…) ; compagnons et réplicas qui ne reconnaissent plus la console |
| `directory/<contrôleur>.tar.bz2` | sauvegarde de l'annuaire Samba AD faite par un contrôleur (`samba-tool domain backup offline`) | annuaire à reconstruire depuis l'autre contrôleur seulement |
| `manifest.json` | version, schéma, taille et SHA-256 de chaque partie | — |

Ne sont pas sauvegardés : `/var/lib/libreds/backups` (les archives elles-mêmes, les copies d'avant
migration) et `/var/lib/libreds/hydra` (sockets du SSO, recréés au démarrage).

La sauvegarde de l'annuaire est faite par le compagnon d'un contrôleur (`libreds-dc` 0.10.0 ou plus récent),
sans arrêter Samba, puis envoyée à la console par morceaux de 4 Mo (reprise en cas de coupure). Elle
contient **toute** la base de l'annuaire, empreintes des mots de passe comprises. Sans contrôleur à jour
qui répond dans les 20 minutes, l'archive est faite sans elle et marquée « Partielle ».

## Vérifications avant chiffrement

À chaque sauvegarde, avant de chiffrer :

- l'export de la base est relu en entier par `pg_restore` ;
- l'archive de l'annuaire est ouverte et doit contenir `private/sam.ldb` ;
- la clé maîtresse doit être présente.

Chaque contrôle apparaît dans **Détails** de la sauvegarde. Un contrôle en échec rend la sauvegarde
« Échec » (base) ou « Partielle » (annuaire, fichier illisible, copie vers une destination en échec).

## Chiffrement : clés age

L'archive est chiffrée avec [age](https://age-encryption.org) pour chacune des clés publiques saisies
dans la console. **Le serveur ne peut pas relire ses propres archives** : seule la clé privée, gardée
ailleurs, le peut. Sans clé publique, aucune sauvegarde n'est faite.

Créez la paire de clés sur un poste d'administration, **pas sur le serveur LibreDS** :

```sh
sudo apt install age
age-keygen -o libreds-backup.key
```

La commande affiche `Public key: age1…` : collez cette ligne dans **Chiffrement → Clés publiques**.

Sous Windows (PowerShell, dans son dossier personnel et non dans `C:\Windows\System32`) :

```powershell
winget install --id FiloSottile.age -e
# fermer puis rouvrir PowerShell
cd $env:USERPROFILE
age-keygen -o libreds-backup.key
icacls libreds-backup.key /inheritance:r /grant:r "$($env:USERNAME):(R)"
age-keygen -y libreds-backup.key | Set-Clipboard
```

`icacls` réserve le fichier à son compte (age prévient qu'il est lisible par tous) ; la dernière ligne
copie la clé publique sans retour à la ligne, utile pour une clé post-quantique (environ 2 000 caractères).
Rangez `libreds-backup.key` hors ligne (coffre, clé USB, gestionnaire de mots de passe), si possible en
deux exemplaires : perdue, aucune archive n'est restaurable.

Plusieurs clés sont possibles (une par ligne), par exemple une par administrateur ou une de secours
dans un coffre : n'importe laquelle déchiffre l'archive. Une clé publique SSH (`ssh-ed25519 …`,
`ssh-rsa …`) est aussi acceptée ; la clé privée correspondante doit alors être **sans phrase de passe**
au moment de la restauration (`ssh-keygen -p -f copie-de-la-clé` sur une copie).
Créez-la avec `ssh-keygen -t ed25519 -f libreds-backup` : age ne chiffre pas pour les clés ECDSA, que
`ssh-keygen` crée par défaut depuis OpenSSH 10.7, ni pour les clés FIDO (`sk-…`) ou post-quantiques
(`ssh-mldsa…`) ; la console les refuse avec un message qui le dit. Pour une clé post-quantique, utilisez
`age-keygen -pq` (ci-dessous).

Avec age 1.3 ou plus récent, `age-keygen -pq` crée une clé post-quantique (`age1pq1…`), acceptée
elle aussi (Debian 13 fournit age 1.2 : la clé `age1…` classique convient).

Une modification des clés ne vaut que pour les archives suivantes.

## Planification et conservation

- **Sauvegarde automatique chaque jour** à l'heure choisie (heure du serveur). Si le service était
  arrêté à cette heure, la sauvegarde manquée est faite à son redémarrage. **Sauvegarder maintenant** lance une sauvegarde à tout moment.
- **Copies locales gardées** : nombre d'archives laissées sur le serveur, dans
  `/var/lib/libreds/backups/archives` (1 à 60, 3 par défaut). Ce sont elles que **Télécharger** propose.
- **Sur chaque destination**, LibreDS garde la dernière archive de chacun des *N* derniers jours
  (14 par défaut) et de chacun des *M* derniers mois (6 par défaut), et supprime les autres. Il ne
  touche qu'à ses propres fichiers `libreds-backup-AAAAMMJJTHHMMSSZ.tar.age`.

Prévoyez sur le serveur environ deux fois la taille d'une archive en plus des copies locales : la
sauvegarde de l'annuaire et l'export de la base sont préparés dans `/var/lib/libreds/backups/staging`
avant d'être assemblés. L'espace libre est affiché dans la console.

## Destinations

Chaque destination se **teste** depuis la console (écriture, liste et suppression d'un petit fichier).
Après chaque copie, LibreDS relit la liste des fichiers et vérifie la taille de l'archive copiée. Les
mots de passe et clés secrètes sont scellés avec la clé maîtresse : ils ne sont jamais réaffichés ni
écrits dans le journal d'audit.

### Dossier

Un dossier du serveur de la console : disque supplémentaire, clé USB, partage NFS monté… Il doit être
sous `/mnt`, `/media`, `/srv` ou `/var/backups` (seuls dossiers où le service peut écrire,
`ReadWritePaths` de `libreds.service`), hors de `/var/lib/libreds`, et appartenir à `libreds` :

```sh
sudo install -d -o libreds -g libreds -m 0700 /srv/sauvegardes/libreds
```

Un dossier sur le même disque que le serveur ne protège pas d'une panne de ce disque : préférez un
disque à part, ou une autre destination en plus.

### SFTP

Un serveur SSH (`host`, port 22 par défaut, compte, dossier facultatif relatif au compte). Deux modes :

- **Clé SSH générée par LibreDS** (recommandé) : à la création, la console affiche la clé publique à
  ajouter dans `~/.ssh/authorized_keys` du compte sur le serveur distant. Pour limiter ce compte au
  transfert de fichiers, sur le serveur distant :

  ```
  # /etc/ssh/sshd_config.d/libreds-backup.conf
  Match User libreds
      ForceCommand internal-sftp
      AllowTcpForwarding no
      X11Forwarding no
  ```

- **Mot de passe**.

La clé du serveur distant est épinglée à la première connexion (ou saisie à l'avance : `SHA256:…` ou la
ligne de `ssh-keyscan`). Si elle change, les copies échouent jusqu'à ce que vous cochiez « Oublier la clé
retenue » dans la destination (après avoir vérifié que le serveur a bien été réinstallé).

### S3 compatible

Tout stockage objet compatible S3 (MinIO, Garage, Ceph RGW, offres des hébergeurs…) : point d'accès
(`s3.example.test` ou `s3.example.test:9000`, HTTPS seulement), région (`us-east-1` par défaut), compartiment,
préfixe facultatif, identifiant et clé secrète. « Adresses de chemin » pour les serveurs qui ne
gèrent pas les noms de compartiment en sous-domaine (MinIO, Garage).

Donnez au compte les droits de lister, écrire et supprimer dans ce compartiment (ou ce préfixe)
seulement. Avec un verrouillage d'objets (« object lock ») côté stockage, les suppressions de la
conservation échouent tant que le verrou court : la sauvegarde est alors marquée « Partielle ».

### SMB

Un partage Windows ou Samba (SMB 2 ou 3) : serveur, partage, dossier facultatif, compte, domaine
facultatif, mot de passe. Créez un compte dédié n'ayant accès qu'à ce partage.

### WebDAV

Un dossier WebDAV en HTTPS (Nextcloud, ownCloud, serveur Apache ou nginx…), par exemple
`https://cloud.example.test/remote.php/dav/files/sauvegarde/libreds/`, avec un compte et un mot de
passe (pour Nextcloud : un mot de passe d'application).

## Tester une restauration

La console relit chaque archive avant de la chiffrer, mais seul un essai avec la clé privée prouve
qu'elle est restaurable. Récupérez une archive (bouton **Télécharger** de l'historique, ou depuis une
destination), puis, sur le serveur LibreDS ou sur une autre machine où le paquet `libreds` est installé :

```sh
sudo libreds backup verify -identity libreds-backup.key libreds-backup-AAAAMMJJTHHMMSSZ.tar.age
```

déchiffre l'archive et vérifie chaque partie contre le manifeste (taille et SHA-256). Avec
`-restore-test` (root, PostgreSQL local), la base est en plus restaurée dans une base temporaire,
comparée à la version de schéma attendue, puis supprimée :

```sh
sudo libreds backup verify -identity libreds-backup.key -restore-test libreds-backup-AAAAMMJJTHHMMSSZ.tar.age
```

Sur le serveur qui a fait l'archive, le test est enregistré : il apparaît dans la colonne
« Restauration testée » de l'historique et dans le journal d'audit (`backup.restore_test`).
L'archive est dépaquetée dans `/var/tmp` (`-work-dir` pour un autre dossier) puis effacée.

Gardez la clé privée sur le serveur le moins longtemps possible : copiez-la pour l'essai puis
supprimez-la (`shred -u libreds-backup.key`).

## Restaurer la console

Sur le serveur d'origine après une erreur, ou sur une machine neuve (Debian 13) après une panne :

```sh
sudo apt install libreds                     # même version ou plus récente que l'archive
sudo systemctl stop libreds
sudo libreds backup restore -identity libreds-backup.key libreds-backup-AAAAMMJJTHHMMSSZ.tar.age
sudo systemctl start libreds
```

La commande :

1. lit et vérifie **toute** l'archive avant de toucher à quoi que ce soit ;
2. demande de taper `RESTAURER` (`-yes` pour s'en passer) ;
3. fait une copie de sécurité de l'état actuel (base et fichiers, **non chiffrée**, lisible par root
   seulement) dans `/var/lib/libreds/backups/safety/avant-restauration-<date>.tar` ;
4. remplace la base (supprimée puis recréée, propriétaire `libreds`) ;
5. remet les fichiers de `/etc/libreds` et `/var/lib/libreds` avec leurs droits et propriétaires
   (les fichiers absents de l'archive sont gardés) ;
6. applique les migrations si l'archive vient d'une version plus ancienne.

Elle refuse de tourner si le service est démarré. Une archive d'une version **plus récente** que le
paquet installé est refusée au démarrage : installez d'abord la bonne version. Avec une base sur un
autre serveur PostgreSQL (`database.url` ailleurs qu'en local), la base est restaurée par
`pg_restore --clean` sur cette URL.

Vérifiez ensuite : connexion d'un administrateur avec sa double authentification (preuve que la clé
maîtresse correspond), page Contrôleurs de domaine (compagnons connectés), page Points d'entrée.
Supprimez la copie de sécurité une fois la restauration validée.

### Restauration manuelle

Sans la commande (archive faite par une autre installation, essai à part), avec `age` :

```sh
age -d -i libreds-backup.key libreds-backup-AAAAMMJJTHHMMSSZ.tar.age > archive.tar
mkdir archive && tar -C archive -xf archive.tar
cat archive/manifest.json                     # parties, tailles, SHA-256
```

`archive/database.dump` se restaure avec `pg_restore`, `archive/files/` contient les fichiers sous
leur chemin d'origine. Supprimez `archive.tar` et `archive/` ensuite : ils ne sont plus chiffrés.

## Contrôleurs de domaine

Avec deux contrôleurs, chacun a une copie complète de l'annuaire : un contrôleur perdu se remplace en
installant une machine neuve et en la joignant au domaine depuis l'assistant (« Rejoindre un domaine
existant »), puis en supprimant l'ancien de la page Contrôleurs de domaine. C'est la voie normale.

La sauvegarde de l'annuaire sert contre la perte des **deux** contrôleurs, ou une suppression massive
répliquée. Sa restauration recrée un domaine à partir de zéro sur une machine neuve : procédure de
dernier recours de Samba, à faire **avant** de remettre en ligne un ancien contrôleur.

`libreds backup restore` indique où se trouve la sauvegarde de l'annuaire extraite de l'archive
(`/var/lib/libreds/backups/restore-<date>/directory/<contrôleur>.tar.bz2`). Copiez-la sur la machine
neuve (Debian 13, paquet `libreds-dc` installé, **sans** provisionner de domaine), puis :

```sh
sudo systemctl stop samba-ad-dc
sudo samba-tool domain backup restore --backup-file=dc1.tar.bz2 \
    --newservername=DC3 --targetdir=/var/lib/samba-restore
```

`--newservername` est obligatoire : le contrôleur restauré prend un nouveau nom, les anciens sont
considérés comme perdus. Samba crée dans `/var/lib/samba-restore` une configuration et une base
complètes ; suivez ensuite la documentation de Samba (« Restoring a backup ») pour démarrer
`samba` avec `/var/lib/samba-restore/etc/smb.conf`, puis rattachez ce contrôleur à la console et
joignez-y un second contrôleur depuis l'assistant. Supprimez le fichier `.tar.bz2` après usage : il
contient l'annuaire en clair.

Sur chaque contrôleur, `/etc/libreds-dc/` contient l'identité du compagnon (incluez-le dans la
sauvegarde de la machine) ; un contrôleur qui l'a perdu se remplace comme un contrôleur perdu.

## Avant une mise à jour

Le paquet fait toujours une copie de la base avant chaque migration
(`/var/lib/libreds/backups/libreds-pre-migration-*.dump`, non chiffrée) : elle protège une mise à
jour, pas une panne de disque.

## Ancienne méthode (avant 0.10.0)

Le script `/usr/local/sbin/libreds-backup` et la minuterie `libreds-backup.timer` proposés par les
versions précédentes de cette page peuvent être retirés une fois la première sauvegarde de la console
réussie et testée :

```sh
sudo systemctl disable --now libreds-backup.timer
sudo rm /etc/systemd/system/libreds-backup.{service,timer} /usr/local/sbin/libreds-backup
sudo systemctl daemon-reload
```

Les archives déjà faites (`/var/backups/libreds`) se restaurent toujours à la main : `pg_restore` pour
la base, `tar` pour les fichiers, puis `libreds migrate`.
