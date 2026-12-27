# Score de sécurité

La page **Général › Score de sécurité** (permission `system.read`) passe en revue les comptes, les
ordinateurs, l'infrastructure et l'exploitation. Chaque point de contrôle vaut un nombre de points (son
impact) ; le score est la part des points obtenus, sur 100. La page donne pour chaque point le risque, la
correction et un lien vers la page qui la fait, et classe les actions par points à gagner.

## Calcul

- **Conforme** : tous les points ; **Non conforme** : aucun.
- **Partiel** : pour un point qui porte sur une liste (comptes, ordinateurs, clients RADIUS), les points
  sont proportionnels à la part conforme ; pour la politique de mots de passe, au barème ci-dessous.
- **Sans objet** (rien à contrôler : SSO arrêté, annuaire pas encore installé, RADIUS arrêté…) et
  **Erreur** (données illisibles, message affiché) : le point ne compte pas, ni dans les points obtenus
  ni dans le total.
- Le score est calculé à la demande et gardé une minute (**Recalculer** pour le refaire tout de suite).

## Points de contrôle

| Catégorie | Point | Impact | Règle |
|---|---|---|---|
| Identités | Second facteur des utilisateurs | 10 | Comptes de personnes actifs (hors comptes intégrés, de service et boîtes partagées) avec un second facteur fort ; sans objet si le SSO est arrêté |
| Identités | Second facteur exigé à la connexion | 8 | « MFA obligatoire » dans le SSO, ou une règle d'accès conditionnel active, « toujours », MFA ou carte à puce, sans groupe ni application |
| Identités | Politique de mots de passe | 8 | Longueur ≥ 12 : 4 (≥ 8 : 2) ; complexité : 2 ; verrouillage entre 1 et 10 essais : 2 (au-delà : 1) |
| Identités | Comptes inactifs | 6 | Comptes de personnes sans connexion depuis 90 jours (ou jamais connectés et créés depuis plus de 90 jours) |
| Administrateurs | Second facteur des administrateurs de la console | 10 | Comptes actifs de la console avec un TOTP |
| Administrateurs | Nombre de comptes à privilèges | 6 | 5 comptes actifs au plus dans les groupes d'administration de l'annuaire (groupes imbriqués compris) ou liés à un administrateur |
| Administrateurs | Comptes à privilèges inactifs | 4 | Comme « Comptes inactifs », pour les comptes à privilèges (hors Administrator) |
| Ordinateurs | LAPS sur les ordinateurs | 8 | Ordinateurs joints avec LAPS activé pour leur système et un mot de passe déjà changé |
| Ordinateurs | Ordinateurs sans nouvelles | 4 | Ordinateurs vus par la console depuis moins de 30 jours |
| Ordinateurs | Agents à mettre à jour | 4 | Agents des ordinateurs actifs à la version de la console |
| Ordinateurs | Connexion SSH par mot de passe | 4 | Serveurs Linux actifs dont sshd refuse les mots de passe |
| Infrastructure | Contrôleur de domaine de secours | 8 | Au moins deux contrôleurs actifs |
| Infrastructure | Version de la console | 6 | Dernière version du dépôt ; sans objet si la recherche de mises à jour est arrêtée |
| Infrastructure | Versions des contrôleurs | 4 | Contrôleurs à la version de la console |
| Infrastructure | LAPS sur les contrôleurs | 4 | LAPS activé pour les contrôleurs |
| Infrastructure | Message-Authenticator exigé | 4 | Clients RADIUS actifs qui l'exigent (BlastRADIUS) ; sans objet si RADIUS est arrêté |
| Exploitation | Sauvegardes | 10 | Sauvegardes planifiées et une réussie depuis moins de 7 jours |
| Exploitation | Restauration testée | 4 | Test de restauration (`libreds backup verify -restore-test`) depuis moins de 180 jours |
| Exploitation | Export des journaux | 6 | Export GELF actif avec le flux du journal d'audit |
| Exploitation | Intégrité du journal d'audit | 6 | Dernière vérification de la chaîne réussie, il y a moins de 48 h |
| Exploitation | Envoi d'e-mails | 2 | Dernier envoi réussi |

La date de dernière connexion vient de l'attribut `lastLogonTimestamp` de l'annuaire, répliqué à 14 jours
près : 90 jours couvrent largement cette marge. L'expiration périodique des mots de passe n'est pas un point
de contrôle (ANSSI, NIST : à n'imposer qu'en cas de compromission).

## Traiter autrement ou accepter un risque

Avec la permission `settings.write`, un point non conforme peut être marqué, avec une raison :

- **Traité autrement** : une autre mesure couvre le risque (autre outil, procédure) ; le point compte comme
  conforme ;
- **Risque accepté** : le risque est connu ; le point ne rapporte rien et passe dans l'onglet « Risques
  acceptés ».

Chaque décision et son annulation sont dans le journal d'audit (`security_score.resolve`,
`security_score.unresolve`). Un point sans objet ou en erreur n'est pas compté, même marqué.

## Listes et droits

Les comptes et ordinateurs en cause (50 au plus par point) ne sont donnés qu'avec le droit qui permet de les
lire : `users.read` (comptes de l'annuaire), `admins.read` (administrateurs de la console), `devices.read`
(ordinateurs, clients RADIUS), `system.read` (contrôleurs). Sans ce droit, la page n'affiche que leur nombre.

## Historique

La console principale relève le score une fois par jour (date du serveur) ; les relevés des 400 derniers
jours sont gardés. La courbe « Évolution » montre 30 jours, 90 jours ou un an.

## API

| Méthode | Chemin | Permission |
|---|---|---|
| `GET` | `/api/v1/security-score` (`?refresh=true` pour recalculer) | `system.read` |
| `GET` | `/api/v1/security-score/history?days=1..400` (90 par défaut) | `system.read` |
| `PUT` | `/api/v1/security-score/checks/{id}/resolution` (`kind` `alternate` \| `accepted`, `reason` ≤ 500 caractères) | `settings.write` |
| `DELETE` | `/api/v1/security-score/checks/{id}/resolution` | `settings.write` |

Exemple :

```bash
curl -s -H "Authorization: Bearer $LIBREDS_TOKEN" https://console.entreprise.fr/api/v1/security-score | jq '{score, actions: [.checks[] | select(.status == "fail" or .status == "partial") | {id, gain: (.impact - .points)}]}'
```
