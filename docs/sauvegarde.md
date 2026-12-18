# Sauvegarde et restauration

LibreDS garde son état dans deux endroits, à sauvegarder **ensemble** :

| Élément | Contenu | Sans lui |
|---|---|---|
| Base PostgreSQL `libreds` | comptes d'administration, rôles, audit, organisation, contrôleurs, mots de passe d'application (empreintes), points d'entrée… | tout est perdu |
| `/var/lib/libreds/` | `master.key` (clé maîtresse), `tls/` (autorité interne `ca.key` / `ca.crt`, certificats publics) | secrets TOTP, identifiants de l'annuaire et des fournisseurs DNS illisibles ; compagnons et réplicas qui ne reconnaissent plus la console |
| `/etc/libreds/` | `libreds.yaml` (et, sur un serveur de messagerie, `auth-check.*`) | configuration à refaire |

La clé maîtresse chiffre les secrets stockés en base : une copie de la base sans **sa** `master.key`
ne sert à rien, et la clé seule non plus. Rangez les sauvegardes hors de la machine, avec des droits
réservés à root : elles contiennent l'autorité interne et la clé maîtresse.

Le paquet fait déjà une sauvegarde de la base avant chaque migration
(`/var/lib/libreds/backups/libreds-pre-migration-*.dump`) : elle protège une mise à jour, pas une panne
de disque.

## Sauvegarde quotidienne

Sur le serveur de la console principale, un script, un service et une minuterie systemd ; conservation
14 jours. Script `/usr/local/sbin/libreds-backup` (`sudo chmod 0700 /usr/local/sbin/libreds-backup`) :

```sh
#!/bin/sh
set -eu
umask 077
d=/var/backups/libreds
t=$(date +%Y%m%dT%H%M)
install -d -m 0700 "$d"
runuser -u libreds -- pg_dump --format=custom --no-owner -d libreds > "$d/libreds-$t.dump"
tar -C / --exclude=var/lib/libreds/backups -czf "$d/libreds-fichiers-$t.tar.gz" etc/libreds var/lib/libreds
find "$d" -type f -mtime +14 -delete
```

```ini
# /etc/systemd/system/libreds-backup.service
[Unit]
Description=Sauvegarde LibreDS (base + clé maîtresse + configuration)
After=postgresql.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/libreds-backup
```

```ini
# /etc/systemd/system/libreds-backup.timer
[Unit]
Description=Sauvegarde LibreDS quotidienne

[Timer]
OnCalendar=*-*-* 02:30
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now libreds-backup.timer
sudo systemctl start libreds-backup.service && ls -l /var/backups/libreds   # premier essai
```

Copiez ensuite `/var/backups/libreds` ailleurs (rsync, restic, borg…), chiffré si la destination
n'est pas à vous.

## Restauration

Sur une machine neuve (même version de Debian), ou sur la même après une panne :

```sh
sudo apt install libreds                     # même version ou plus récente que la sauvegarde
sudo systemctl stop libreds
sudo tar -C / -xpzf libreds-fichiers-AAAAMMJJTHHMM.tar.gz          # /etc/libreds et /var/lib/libreds
sudo chown libreds: /var/lib/libreds/master.key && sudo chmod 600 /var/lib/libreds/master.key
sudo -u postgres dropdb --if-exists libreds
sudo -u postgres createdb -O libreds libreds
sudo -u postgres pg_restore --no-owner --role=libreds -d libreds < libreds-AAAAMMJJTHHMM.dump
sudo libreds migrate                         # si la sauvegarde vient d'une version plus ancienne
sudo systemctl start libreds
```

Depuis la 0.7.6, la console refuse une `master.key` qui n'appartient pas à `libreds` ou qui est lisible
par d'autres (groupe compris) : la deuxième ligne le garantit si les identifiants diffèrent sur la machine
neuve.

Le fichier est lu par le shell (`<`) : il n'a pas besoin d'être lisible par l'utilisateur `postgres`.
Une sauvegarde d'une version plus ancienne est mise à niveau par `libreds migrate` ; une sauvegarde
d'une version **plus récente** que le paquet installé est refusée au démarrage (installez d'abord la
bonne version).

Vérifiez ensuite : connexion d'un administrateur avec sa double authentification (preuve que la
clé maîtresse correspond), page Contrôleurs de domaine (compagnons connectés), page Points d'entrée.

Procédure vérifiée pour la 0.1.0 : sauvegarde d'une base d'une version antérieure, restauration dans
une base neuve, migration jusqu'au schéma courant, connexion avec TOTP.

## Contrôleurs de domaine

L'annuaire (Samba AD) n'est pas dans la base LibreDS. Avec deux contrôleurs, chacun a une copie
complète de l'annuaire : un contrôleur perdu se remplace en installant une machine neuve et en la
joignant au domaine depuis l'assistant (« Rejoindre un domaine existant »), puis en supprimant
l'ancien de la page Contrôleurs de domaine.

Contre la perte des deux contrôleurs (ou une suppression massive répliquée), gardez aussi une
sauvegarde Samba, faite sur un contrôleur :

```sh
sudo samba-tool domain backup online --server=$(hostname -f) --targetdir=/var/backups/samba -U Administrator
```

Sa restauration (`samba-tool domain backup restore`) recrée un domaine sur une machine neuve : c'est
une procédure de dernier recours de Samba, non pilotée par LibreDS dans cette version.

Sur chaque contrôleur, `/etc/libreds-dc/` contient l'identité du compagnon (incluez-le dans la
sauvegarde de la machine) ; un contrôleur qui l'a perdu se remplace comme un contrôleur perdu.
