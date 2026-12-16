# LibreDS 0.2.0 — notes de version

Première version de la phase « Appareils et accès » : joindre un serveur Linux au domaine avec un jeton,
et décider depuis la console qui s'y connecte et qui y utilise sudo.

## Nouveautés

**Serveurs Linux joints au domaine** (page Appareils → Serveurs Linux, guide
[serveurs-linux.md](serveurs-linux.md))
- Paquet `libreds-agent` (.deb, .rpm) : `sudo libreds-agent join --url … --token …` joint le serveur
  sans mot de passe d'administrateur du domaine. LibreDS crée le compte d'ordinateur avec un mot de
  passe à usage unique, qu'adcli remplace pendant la jonction.
- Jetons d'enrôlement : validité de 1 h à 30 jours, nombre de serveurs, unité d'organisation des
  comptes d'ordinateur ; affichés une seule fois, stockés hachés, révocables.
- L'agent règle DNS (systemd-resolved : seulement les noms du domaine), horloge (chrony sur les
  contrôleurs), Kerberos, SSSD, sudo et la création des dossiers personnels, puis se synchronise chaque
  minute et corrige les modifications locales.
- Liste des serveurs : système, adresse, dernier contact, état (à jour, en attente, injoignable,
  erreur). Supprimer un serveur supprime son compte d'ordinateur.

**Règles d'accès (HBAC) et règles sudo** (menu Politiques)
- Groupes de l'annuaire autorisés à se connecter, sur tous les serveurs ou certains.
- Groupes autorisés à utiliser sudo, avec ou sans mot de passe (case « Sans mot de passe »).
- Règles créées à l'installation : Domain Admins se connecte partout et utilise sudo avec son mot de
  passe.
- Case « Noms courts sur les serveurs » (activée par défaut) : `p.martin` au lieu de
  `p.martin@domaine`.

**API**
- `/devices`, `/devices/tokens`, `/devices/settings`, `/policies/hbac`, `/policies/sudo` ;
  `/agent/enroll` et `/agent/sync` pour l'agent (secret `lds_dev_…`).
- Permissions `devices.read`, `devices.write`, `policies.write` : rôle « Administrateur des appareils »
  complété, `devices.read` ajouté à « Lecture seule ».

## Mise à jour depuis la 0.1.2

```sh
sudo apt update && sudo apt upgrade
```

La migration `0015` crée les tables des appareils et des règles. Rien ne change sur les contrôleurs.

## Vérifié

- Jonction réelle avec adcli et le mot de passe à usage unique contre un contrôleur Samba AD, via l'API.
- Configuration SSSD générée, contre le même contrôleur : comptes et groupes résolus en noms courts et
  en noms complets, connexion acceptée pour Domain Admins et refusée (« Permission denied ») aux autres
  comptes, `sudo -l` conforme à la règle (NOPASSWD), fichier sudoers accepté par `visudo`.
- À dérouler sur un vrai serveur Debian 13 avant la mise en service : `join` complet avec
  systemd-resolved et chrony, connexion SSH d'un compte du domaine, bascule des noms courts depuis la
  console.
