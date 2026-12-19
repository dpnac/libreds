# LibreDS 0.10.0 — notes de version

LibreDS fait lui-même ses **sauvegardes** : base, configuration, clé maîtresse, autorités internes et
annuaire Samba AD, dans une archive chiffrée pour vos clés publiques, vérifiée, gardée sur le serveur et
copiée vers vos destinations. Migration `0040`. Procédure complète : [docs/sauvegarde.md](sauvegarde.md).

## Sauvegardes (Administration → Sauvegardes)

- **Contenu** : base PostgreSQL entière (SSO compris), `/etc/libreds` et `/var/lib/libreds` (clé maîtresse,
  autorité interne), et la sauvegarde de l'annuaire faite par un contrôleur
  (`samba-tool domain backup offline`, sans arrêter Samba), envoyée à la console par morceaux avec reprise.
- **Chiffrement age** pour une ou plusieurs clés publiques (`age1…` ou clé SSH) : le serveur ne peut pas
  relire ses propres archives. Sans clé, aucune sauvegarde n'est faite.
- **Vérifications avant chiffrement** : export de la base relu en entier par `pg_restore`, archive de
  l'annuaire ouverte (`private/sam.ldb`), présence de la clé maîtresse ; chaque contrôle est visible dans
  **Détails**.
- **Planification** quotidienne à l'heure choisie (sauvegarde manquée faite au redémarrage) et bouton
  **Sauvegarder maintenant**.
- **Destinations**, plusieurs à la fois, chacune testable depuis la console :
  - *Dossier* sous `/mnt`, `/media`, `/srv` ou `/var/backups` (disque, clé USB, NFS) ;
  - *SFTP* avec une clé SSH générée par LibreDS (ou un mot de passe), clé du serveur épinglée ;
  - *S3 compatible* (MinIO, Garage, Ceph…) ;
  - *SMB* (partage Windows ou Samba) ;
  - *WebDAV* en HTTPS (Nextcloud…).
- **Conservation** : *N* copies locales (3 par défaut, téléchargeables depuis l'historique) ; sur chaque
  destination, la dernière archive de chacun des 14 derniers jours et des 6 derniers mois (réglable).
  LibreDS ne supprime que ses propres archives.
- Une sauvegarde sans annuaire (aucun contrôleur à jour) ou dont une copie a échoué est marquée
  **Partielle**.
- Secrets des destinations (mots de passe, clés secrètes S3, clé privée SFTP) scellés avec la clé
  maîtresse, jamais réaffichés ni audités.

## Restauration

- `libreds backup verify -identity CLÉ ARCHIVE` : déchiffre et vérifie chaque partie contre le manifeste.
- `-restore-test` : restaure la base dans une base temporaire, contrôle le schéma, la supprime, et
  enregistre le test (colonne **Restauration testée**, audit `backup.restore_test`).
- `libreds backup restore -identity CLÉ ARCHIVE` (service arrêté) : vérifie toute l'archive, fait une
  copie de sécurité de l'état actuel, remet la base et les fichiers, applique les migrations, et indique
  la commande `samba-tool domain backup restore` pour l'annuaire.

## Droits

- Nouvelle permission `backups.write` (réglages, destinations, lancement, téléchargement), réservée aux
  administrateurs globaux ; la page se consulte avec `system.read`.
- Le service peut écrire dans `/mnt`, `/media`, `/srv` et `/var/backups` (`ReadWritePaths` de
  `libreds.service`) : uniquement dans un dossier qui appartient à `libreds`.

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```

Mettez aussi à jour `libreds-dc` sur les contrôleurs : seul un compagnon 0.10.0 sait sauvegarder
l'annuaire. Puis, dans la console : créez une paire de clés age **sur un poste d'administration**
(`age-keygen -o libreds-backup.key`), collez la clé publique, ajoutez une destination, testez-la,
**Sauvegarder maintenant**, puis faites un essai de restauration (`libreds backup verify -restore-test`).

Si vous utilisiez le script `libreds-backup` des versions précédentes, il peut être retiré une fois la
première sauvegarde réussie et testée (voir la fin de [docs/sauvegarde.md](sauvegarde.md)).
