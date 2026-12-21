# LibreDS 0.15.1 — notes de version

Version de correction des serveurs Linux. Migration `0050`. Mettez à jour la console **et** `libreds-agent` sur les
serveurs.

## Corrections

- **Clé SSH refusée avec le nom complet** : un compte qui se connectait avec son UPN (`agent.build@entreprise.fr`),
  `nom@domaine` ou `DOMAINE\nom` voyait sa clé refusée, puis le mot de passe demandé : l'agent n'écrivait les clés
  que sous le nom court. Il les écrit désormais sous chacune de ces formes ; la console envoie l'UPN des comptes avec
  leurs clés. Aucun fichier ne prend le nom d'un compte local (`/etc/passwd`), ni un nom porté par deux comptes.
- **Règles sudo lues dans l'annuaire** : SSSD restait libre de lire des objets `sudoRole` dans tout l'annuaire, alors
  que LibreDS écrit lui-même les règles sudo. Quiconque pouvait créer un tel objet dans une partie de l'annuaire
  pouvait se donner des droits sudo sur les serveurs dont SSSD sert sudo. `sssd.conf` contient désormais
  `sudo_provider = none` (SSSD redémarre une fois après la mise à jour).
- **SSSD qui ne redémarre pas** : l'agent s'arrêtait là, sans appliquer les règles sudo ni les clés SSH. Il applique
  désormais le reste, signale toutes les erreurs ensemble et réessaie de redémarrer SSSD à la synchronisation
  suivante.
- **`AuthorizedKeysFile` défini ailleurs** : sshd garde la première valeur lue ; placée dans `sshd_config` avant la
  ligne `Include`, ou remise par un outil de gestion de configuration, elle cachait les clés des comptes sans le
  dire. L'agent interroge `sshd -T` à chaque changement de la configuration de sshd et le signale dans la console.

Documentation : [ssh.md](ssh.md#clés-publiques-des-comptes), [serveurs-linux.md](serveurs-linux.md).

## Mise à jour

Console :

```bash
sudo apt update && sudo apt install libreds
```

Serveurs Linux :

```bash
sudo apt update && sudo apt install libreds-agent
```
