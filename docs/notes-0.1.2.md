# LibreDS 0.1.2 — notes de version

Version corrective de la 0.1.1, issue de l'installation réelle d'un réplica sur une image Debian 13 de
fournisseur cloud (systemd-resolved actif).

## Corrections

**Réplication et Kerberos sur un contrôleur installé en 0.1.1**
- Le compagnon (`UMask=0077`) créait `/etc/systemd/resolved.conf.d` lisible par root seulement :
  systemd-resolved, qui ne tourne pas en root, ignorait le routage du domaine vers Samba. Symptômes sur
  un réplica : `kinit` → « Cannot find KDC », `samba-tool drs showrepl` → `WERR_FILE_NOT_FOUND` sur
  toutes les partitions (Samba résout le nom `<GUID>._msdcs.<domaine>` du principal par le système).
- Les dossiers créés par le compagnon le sont désormais en `0755` ; la tâche de liaison ouvre le dossier
  existant et redémarre systemd-resolved.

**SYSVOL à la jonction d'un réplica**
- La première copie de SYSVOL partait en même temps que l'ouverture du partage sur le principal et
  pouvait échouer (tâche « Échec », rattrapée par la copie périodique 5 minutes plus tard). Elle est
  maintenant réessayée pendant environ une minute et demie.

**État de la réplication (page Contrôleurs de domaine)**
- Un lien qui n'a encore jamais répliqué, sans aucun échec (`last success: NTTIME(0)`, juste après une
  jonction), s'affiche « En attente » au lieu de « Échec · was successful ».
- L'heure de la dernière réplication, donnée par Samba dans le fuseau du serveur (`CET`…), était lue
  comme UTC : « il y a … » était décalé d'une heure.

## Mise à jour depuis la 0.1.1

Sur chaque serveur :

```sh
sudo apt update && sudo apt upgrade
```

La migration `0014` relance la tâche de liaison sur chaque contrôleur dès que son compagnon annonce
la 0.1.2. Vérification sur un réplica :

```sh
resolvectl status | head -8      # Global : DNS Servers et DNS Domain ~domaine
sudo samba-tool drs showrepl --summary
```

Correctif manuel équivalent, sans attendre la mise à jour :

```sh
sudo chmod 755 /etc/systemd/resolved.conf.d
sudo chmod 644 /etc/systemd/resolved.conf.d/libreds-dc.conf
sudo systemctl restart systemd-resolved
```

## Vérifié pour cette version

- Tests unitaires et d'intégration (PostgreSQL, Samba AD réel), `golangci-lint`, `svelte-check` ;
  création des dossiers sous `UMask=0077` et réparation d'un dossier `0700` couvertes par des tests.
