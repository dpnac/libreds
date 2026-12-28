# LibreDS 0.23.0 — notes de version

**Mise à jour des agents** : l'agent `libreds-agent` des ordinateurs Windows et des serveurs Linux installe
lui-même la version de la console, par vagues (ordinateurs pilotes, puis tous), dans une plage horaire, avec
un nombre limité de mises à jour en même temps. Désactivé par défaut. Migration `0057`.
Documentation : [mises-a-jour.md](mises-a-jour.md#agents-des-ordinateurs).

## Console

- **Mises à jour** : section **Agents des ordinateurs** (réglages confirmés par un code de double
  authentification, compteurs, ordinateurs à mettre à jour, en cours ou en échec, case « Pilote »,
  **Relancer**, fin du journal de l'installation).
- **Ordinateurs** : mise à jour de l'agent en cours ou en échec à côté de sa version.
- **Vue d'ensemble** : la carte « step-ca — Non configuré » est remplacée par l'état des autorités
  intégrées (CA interne, autorité SSH, autorité des cartes à puce : active ou non, date d'expiration).
  step-ca n'est ni installé ni nécessaire.
- **Supervision** : alerte `agent_updates_failed`.

## Agents

- Windows : téléchargement du MSI de la console (CA épinglée, taille et SHA-256 vérifiées), copie de
  l'agent détachée du service (`update-run`) qui lance `msiexec /i … /qn /norestart`, codes 0, 3010 et 1641
  acceptés, journal `C:\ProgramData\LibreDS\agent\update\`, service redémarré au besoin.
- Linux : `systemd-run` d'une unité `libreds-agent-update-*` qui installe `libreds-agent` (et
  `libreds-cli` s'il est installé) à la version exacte depuis les sources APT, sans autre paquet.
- Résultat renvoyé à la console jusqu'à son accusé de réception ; une même demande n'est jamais lancée
  deux fois.

## API

- `GET /agent-updates` (`devices.read`), `PUT /agent-updates` (`updates.install` + `current_code`),
  `PUT /devices/{id}/agent-update` (`updates.install` : `pilot`, `retry`) ; `update` dans `GET /devices` ;
  `authorities` dans `GET /system`.
- Audit : `agent_update.settings`, `device.update_pilot`, `device.update_retry`, `device.update_start`,
  `device.update_finish`.

## Mise à jour

Migration `0057` (table `agent_update_settings`, colonnes `update_*` de `devices`), appliquée par le
paquet. Les agents antérieurs à 0.23.0 ne savent pas se mettre à jour : une fois à la main
(`sudo apt update && sudo apt install --only-upgrade libreds-agent` sous Linux, MSI de la console sous
Windows), ensuite la console s'en charge si elle est activée.
