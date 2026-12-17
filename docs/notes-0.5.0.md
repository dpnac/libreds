# LibreDS 0.5.0 — notes de version

Administrateurs locaux gérés par LibreDS (LAPS) : mot de passe aléatoire propre à chaque ordinateur,
conservé chiffré, changé régulièrement et après chaque affichage. Voir [laps.md](laps.md).

## Nouveautés

- Page **Administrateurs locaux (LAPS)** (Appareils) : activation par plateforme (Windows, Linux),
  âge maximal (30 jours par défaut), changement après affichage (8 heures par défaut, ou jamais), liste
  des ordinateurs avec leur état, boutons **Afficher** et **Renouveler**.
- Windows : compte Administrateur intégré (RID 500, quel que soit son nom), activé s'il était désactivé.
  Linux : `root`.
- L'agent tire le mot de passe (24 caractères), le garde dans son état jusqu'à ce que la console en
  confirme la réception, et le renvoie après une coupure : aucun mot de passe appliqué n'est perdu.
- LibreDS chiffre le mot de passe avec la clé maîtresse et garde le précédent (ordinateur restauré
  depuis une sauvegarde). Jamais dans les journaux ni dans l'audit.
- Audit : `device.laps_change` (changement appliqué, avec la raison), `device.laps_reveal` (affichage,
  avec l'administrateur), `device.laps_rotate` (renouvellement demandé).
- Nouvelle permission `devices.secrets` (afficher, renouveler), donnée aux rôles administrateur global
  et appareils ; le rôle lecture seule voit l'état, jamais le mot de passe.
- API : `POST /devices/{id}/laps/reveal`, `POST /devices/{id}/laps/rotate` ; `GET /devices` renvoie
  l'état (`laps`) ; `PUT /devices/settings` accepte les réglages LAPS et ne modifie que les champs envoyés.

## Mise à jour

1. Console : sur le contrôleur principal, puis sur le réplica.

   ```sh
   sudo apt update && sudo apt upgrade
   ```

   Migration `0024` (réglages et table `device_laps`), sauvegarde automatique avant migration.

2. Agents : la gestion exige `libreds-agent` 0.5.0.
   - Serveurs Linux : `sudo apt update && sudo apt upgrade`, puis `sudo systemctl restart libreds-agent`
     (voir [0.5.1](notes-0.5.1.md)) ;
   - Ordinateurs Windows : réinstaller le MSI servi par la console (voir
     [ordinateurs-windows.md](ordinateurs-windows.md#mettre-à-jour-lagent)).

   Un agent plus ancien continue de fonctionner ; la page LAPS l'indique « Agent à mettre à jour ».

3. La gestion est **désactivée par défaut** : l'activer sur la page Administrateurs locaux (LAPS).
   Le premier mot de passe de chaque ordinateur arrive à sa synchronisation suivante (une minute environ).

Une stratégie de mots de passe locale trop stricte (longueur supérieure à 24, par exemple) fait échouer le
changement : l'erreur s'affiche sur la page et le changement est redemandé une heure plus tard.
