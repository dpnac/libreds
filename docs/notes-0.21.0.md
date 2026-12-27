# LibreDS 0.21.0 — notes de version

**Score de sécurité** : 21 points de contrôle (comptes, administrateurs, ordinateurs, infrastructure,
exploitation), chacun avec son impact, le risque, la correction et un lien vers la page qui la fait.
Migration `0055`. Documentation : [score-securite.md](score-securite.md).

## Console

- Nouvelle page **Général › Score de sécurité** : score sur 100, évolution sur 30 jours, 90 jours ou un an
  (valeurs aussi en tableau), points par catégorie, actions recommandées classées par points à gagner,
  comptes et ordinateurs en cause.
- Un point peut être marqué **traité autrement** (il compte comme conforme) ou **risque accepté** (il sort
  des actions), avec une raison gardée dans le journal d'audit.
- **Vue d'ensemble** : tuile du score et nombre d'actions recommandées.

## Serveur

- `internal/secscore` : calcul à la demande (gardé une minute), relevé quotidien par la console principale,
  400 jours d'historique.
- Routes `GET /security-score`, `GET /security-score/history` (`system.read`), `PUT` et
  `DELETE /security-score/checks/{id}/resolution` (`settings.write`, audit `security_score.resolve` /
  `security_score.unresolve`). Les listes ne sont renvoyées qu'avec le droit de lecture correspondant.

## Mise à jour

Migration `0055` (tables `security_score_resolutions` et `security_score_history`), appliquée par le
paquet. Le premier relevé de l'historique a lieu au démarrage de la console principale.
