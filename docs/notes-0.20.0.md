# LibreDS 0.20.0 — notes de version

**Conformité RGPD / NIS2** : journal d'audit infalsifiable, durées de conservation réglables et
demandes des personnes (accès, effacement) avec échéance. Migration `0054`.
Documentation : [conformite.md](conformite.md).

## Console

- Nouvelle page **Administration › Conformité (RGPD, NIS2)** :
  - **Intégrité du journal** : état de la chaîne, dernière vérification et anomalies, **Vérifier
    maintenant**, clé publique et points d'ancrage ;
  - **Conservation** : durées des trois groupes de journaux, dernière purge ;
  - **Demandes des personnes** : enregistrement, échéance (un mois, prolongeable à trois), export JSON,
    effacement confirmé par un code de double authentification, refus.
- **Supervision** : nouvelles alertes (journal d'audit en échec de vérification, événements non scellés,
  demandes bientôt dues ou en retard).

## Serveur

- Chaque événement d'audit est scellé dans une chaîne d'empreintes SHA-256 ; la base refuse modification
  et suppression des événements hors purge et effacement.
- Point d'ancrage signé (Ed25519) chaque jour, enregistré comme événement `audit.anchor`, donc envoyé à
  Graylog et aux webhooks ; vérification complète chaque jour.
- Conservation réglable : audit et connexions (1 an par défaut), RADIUS et TACACS+ (90 jours), envois et
  alertes (30 jours). Les purges propres à chaque module sont remplacées par une purge quotidienne
  commune. Les alertes résolues sont désormais gardées 30 jours (7 avant).
- Effacement d'une personne dont le compte a quitté l'annuaire : données propres supprimées, corbeille
  vidée, identifiants remplacés par un pseudonyme stable dans les journaux, chaîne toujours vérifiable.
- Permission `privacy.manage` (administrateurs globaux seulement).
- Dépendance `klauspost/compress` 1.20.2.

## API

- `GET /api/v1/compliance`, `POST /api/v1/compliance/verify`, `GET /api/v1/compliance/anchors`
  (`audit.read`) ; `PUT /api/v1/compliance/retention` (`settings.write`).
- `/api/v1/privacy/requests…` (`privacy.manage`).
- Nouveaux événements d'audit : `audit.anchor`, `retention.update`, `retention.purge`, `privacy.*`.

## Mise à jour

La migration scelle les événements existants dans la chaîne au premier démarrage (quelques secondes
par centaine de milliers d'événements). La première purge a lieu 24 heures après la mise à jour : les
événements d'audit de plus d'un an et les événements RADIUS/TACACS+ de plus de 90 jours seront alors
supprimés ; réglez d'abord les durées si vous devez garder plus.

Depuis la console : **Administration › Mises à jour**. Ou sur le serveur :

```bash
sudo apt update && sudo apt upgrade
```
