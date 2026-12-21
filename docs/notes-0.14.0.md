# LibreDS 0.14.0 — notes de version

**API & webhooks** : un explorateur de l'API REST intégré à la console, et des webhooks signés qui
envoient les événements du journal d'audit à vos outils. Migration `0048`. Documentation :
[api-webhooks.md](api-webhooks.md).

## Console

- Nouvelle page **Administration → API & webhooks**, onglet **API** : adresse de l'API, description
  OpenAPI (YAML et JSON), authentification par compte de service avec un exemple prêt à copier.
- **Explorateur** : toutes les routes par domaine, recherche (chemin, action, permission), filtres par type
  d'accès et « Seulement les routes que je peux appeler » ; pour chaque route la permission demandée (et si
  vous l'avez), les paramètres, les schémas et des exemples ; **Essayer** avec votre session (lectures
  directement, modifications seulement après les avoir autorisées) ; **Copier en curl**.
- Onglet **Webhooks** (administrateur global) : création (adresse HTTPS, événements par familles ou actions,
  échecs inclus ou non, autorité de certification facultative), secret affiché une seule fois, **Tester**,
  **Suspendre**, **Nouveau secret…** (l'ancien signe encore 24 h), **Supprimer…** ; derniers envois avec
  leur état et **Renvoyer**.

## Fonctionnement

- Chaque événement de l'audit est mis en file dans la transaction du changement, puis envoyé en `POST`
  JSON par la console principale, signé : `X-LibreDS-Signature: v1=<HMAC-SHA256>` de
  `<X-LibreDS-Timestamp>.<corps>`.
- Nouveaux essais après 1 min, 5 min, 15 min, 1 h, 3 h, 6 h et 12 h, puis abandon ; envois gardés 30 jours.
- Redirections non suivies ; `http://` accepté vers la boucle locale seulement ; secret chiffré par la clé
  maîtresse, jamais dans les journaux ni dans l'audit.

## API

- `GET|POST /api/v1/webhooks`, `GET|PATCH|DELETE /api/v1/webhooks/{id}`, `POST /api/v1/webhooks/{id}/secret`,
  `POST /api/v1/webhooks/{id}/test`, `GET /api/v1/webhooks/{id}/deliveries`,
  `POST /api/v1/webhooks/{id}/deliveries/{delivery}/retry` ; nouvelle permission `webhooks.write`
  (administrateur global seulement, jamais donnée à un compte de service) ; audit `webhook.*`.
- `GET /api/openapi.json` : la description de l'API en JSON (publique, comme `/api/openapi.yaml`), avec la
  version de la console dans `info.version`.

## Correction

- Description OpenAPI : deux schémas portaient le même nom `UserMFA` (le second, ligne de la vue MFA, est
  renommé `UserMFAOverview`). Les outils qui lisaient la description en YAML strict la refusaient.

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```
