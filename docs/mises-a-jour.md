# Mises à jour depuis la console

La page **Administration › Mises à jour** installe une nouvelle version de LibreDS sur le serveur de la
console, puis sur chaque contrôleur, sans ouvrir de session SSH. Seuls les paquets LibreDS déjà installés
sont mis à jour (`libreds`, `libreds-hydra`, `libreds-dc`, `libreds-cli`, `libreds-agent`), à la version
exacte affichée ; aucun autre paquet du système n'est touché.

## Fonctionnement

### Console

La console tourne sous l'utilisateur `libreds` et ne peut pas installer de paquets. Le paquet `libreds`
(0.18.0 et suivants) installe et active deux unités :

- `libreds-update.path` surveille `/var/lib/libreds/update/request.json` ;
- `libreds-update.service` (root, `libreds update-run`) est la seule unité de LibreDS qui tourne en root.

Quand un administrateur lance la mise à jour, la console écrit la demande : un numéro et une version,
rien d'autre. Le service la relit (fichier ordinaire de 4 Kio au plus, liens refusés), l'efface, puis :

1. `apt-get update` ;
2. vérifie que la version est proposée par les sources APT du serveur (`apt-cache show libreds=<version>`) ;
3. `apt-get install --only-upgrade` des paquets LibreDS installés, à cette version, sans paquet recommandé
   et en gardant les fichiers de configuration modifiés (`--force-confold`) ;
4. relit les versions installées (`dpkg-query`) et écrit le résultat dans
   `/var/lib/libreds-update/status.json` (état, paquets, fin du journal d'APT).

La console redémarre pendant l'installation (le `postinst` du paquet la relance) ; le service, dans sa
propre unité, n'est pas interrompu. La console relit le statut à son retour et termine la mise à jour.
La page reste ouverte : elle attend la console, puis propose de se recharger.

### Contrôleurs

Le compagnon `libreds-dc` tourne en root. La console lui envoie une tâche `update` ; le compagnon lance
`libreds-dc update-run` dans une unité systemd séparée (`systemd-run`), pour que son propre redémarrage
n'interrompe pas APT, puis renvoie l'état dans sa santé. Samba n'est pas arrêté.

Un contrôleur est mis à jour vers la version de la console, qui doit être la dernière publiée : le dépôt
ne propose que la dernière version. Mettez donc la console à jour d'abord. Le contrôleur installé sur le
serveur de la console est mis à jour avec elle.

Un compagnon antérieur à 0.18.0 ne connaît pas encore cette tâche : mettez-le à jour une fois à la main.

```bash
sudo apt update && sudo apt upgrade
```

## Sauvegarde avant la mise à jour

Avant chaque mise à jour, la console fait une sauvegarde complète (voir [sauvegarde.md](sauvegarde.md)).
Elle reprend une sauvegarde réussie de moins d'une heure, ou attend celle qui est en cours. Une sauvegarde
en échec ou partielle annule la mise à jour.

Sans sauvegarde configurée, la mise à jour est refusée, sauf si l'administrateur coche **Mettre à jour
sans sauvegarde**. Rien ne permet de revenir en arrière automatiquement : en cas de problème, restaurez la
sauvegarde.

## Droits et garde-fous

- Permission `updates.install`, accordée seulement aux administrateurs globaux (« * ») ; lecture de la
  page avec `system.read`, recherche immédiate d'une nouvelle version avec `settings.write`.
- Confirmation par un code de double authentification (application ou code de secours) ; refusée aux
  comptes de service.
- Une seule mise à jour à la fois, sur toute l'organisation.
- Délais : 5 minutes pour que le service prenne la demande (sinon, vérifiez
  `systemctl status libreds-update.path`), 30 minutes pour un compagnon, 90 minutes pour l'installation.
- Audit : `update.start` (administrateur), `update.finish` (système, en échec si la mise à jour a échoué),
  `update.check`.

## Dépannage

```bash
systemctl status libreds-update.path
journalctl -u libreds-update.service
cat /var/lib/libreds-update/status.json
```

Sur un contrôleur :

```bash
journalctl -u 'libreds-dc-update-*'
cat /var/lib/libreds-dc/update.json
```

Si APT attend une réponse ou un autre APT tient le verrou, l'installation attend 10 minutes le verrou
puis échoue ; le message d'APT est affiché dans le détail de la mise à jour.
