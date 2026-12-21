# API & webhooks

Toute la console repose sur l'**API REST** de LibreDS : un script ou un outil d'automatisation peut faire
la même chose qu'un administrateur, avec un compte de service. Les **webhooks** signés envoient chaque
événement du journal d'audit à vos outils (automatisation, SIEM, ticketing…) au moment où il se produit.

Page de la console : **Administration → API & webhooks** (onglets **API** et **Webhooks**).

## API REST

| | |
|---|---|
| Base | `https://<console>/api/v1` |
| Description | OpenAPI 3.1 : `GET /api/openapi.yaml` ou `GET /api/openapi.json` (publiques, version de la console dans `info.version`) |
| Format | JSON ; une erreur renvoie `{"error": {"code": "...", "message": "..."}}` avec un `code` stable |

Chaque route porte dans la description :

- `x-permission` : la permission demandée (`users.read`, `groups.write`…) ;
- `x-stages` : l'étape de session requise pour la console (`full` en général) ;
- `security` : qui peut l'appeler (session d'administrateur ou compte de service, compagnon d'un contrôleur,
  agent d'un poste, client d'authentification, utilisateur de l'annuaire dans Mon espace, ou route publique).

### Authentification d'un script

Les scripts utilisent un **compte de service** (page **SSO & applications → Comptes de service**). Ses
portées sont des permissions de l'API : donnez-lui seulement celles dont il a besoin. Il obtient un jeton
OAuth 2.0 (`client_credentials`) puis appelle l'API avec ce jeton :

```bash
TOKEN=$(curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials \
  -d 'scope=users.read' https://console.entreprise.fr/oauth2/token | jq -r .access_token)
curl -s -H "Authorization: Bearer $TOKEN" https://console.entreprise.fr/api/v1/users
```

Certaines permissions ne sont **jamais** données à un compte de service : gestion des administrateurs
(`admins.write`), secrets des contrôleurs, sauvegardes, webhooks. Elles restent à l'administrateur global.

### Explorateur intégré

L'onglet **API** présente toutes les routes, regroupées par domaine :

- recherche par chemin, action ou permission (`users.read`), filtres par domaine et par type d'accès,
  « Seulement les routes que je peux appeler » ;
- pour chaque route : permission demandée (et si vous l'avez), paramètres, schéma du corps et des réponses,
  exemples ; lien direct (`?op=<operationId>`, par exemple `?op=listUsers`) ;
- **Essayer** appelle la route avec votre session de la console. Les lectures (`GET`) partent directement ;
  les modifications (`POST`, `PUT`, `PATCH`, `DELETE`) seulement après avoir coché « Autoriser les requêtes de
  modification » : elles sont réelles et tracées dans l'audit comme depuis le reste de la console ;
- **Copier en curl** donne la commande équivalente avec `$LIBREDS_TOKEN` (jeton d'un compte de service).

## Webhooks

Un webhook est une adresse HTTPS qui reçoit en `POST` les événements du journal d'audit auxquels il est
abonné. Seul l'**administrateur global** les gère (permission `webhooks.write`) : ils font sortir le journal
d'audit de LibreDS, avec le nom et l'adresse IP de l'auteur de chaque action.

### Création

- **Nom** (facultatif) et **adresse** : `https://` obligatoire (`http://` seulement vers la boucle locale,
  `127.0.0.1`, `::1` ou `localhost`), sans identifiant ni mot de passe dans l'adresse, 2048 caractères au
  plus, sans fragment (`#…`). Une adresse avec un paramètre de requête (`?token=…`) est acceptée ; le journal d'audit n'en garde
  que `?…`.
- **Événements** : tous (`*`), des familles (cases de la console : Utilisateurs, Groupes et OU, Ordinateurs,
  SSO et applications…) ou d'autres actions, une par ligne : action exacte (`user.create`) ou famille
  (`dns.*`). Les actions sont celles du journal d'audit. 100 au plus.
- **Envoyer aussi les échecs** : par défaut seuls les événements réussis sont envoyés ; cochée, les refus
  (mot de passe faux, action refusée…) le sont aussi.
- **Autorité de certification** (facultatif) : certificats PEM à accepter en plus des autorités du système
  et de la CA interne de la console, pour un service à certificat privé.

20 webhooks au plus. Le **secret de signature** (`lds_whs_…`) est créé avec le webhook et affiché **une seule
fois** ; LibreDS le garde chiffré (clé maîtresse) et n'en montre ensuite que les 4 derniers caractères.

**Nouveau secret…** en crée un autre ; l'ancien signe aussi pendant **24 heures**, le temps de mettre à jour
le service qui reçoit les événements.

### Requête envoyée

```http
POST /webhook/libreds HTTP/1.1
Content-Type: application/json
User-Agent: LibreDS-Webhooks/0.14.0
X-LibreDS-Event: user.create
X-LibreDS-Delivery: 4821
X-LibreDS-Timestamp: 1797861600
X-LibreDS-Signature: v1=5d7c…e9a0

{
  "event_id": 130512,
  "type": "user.create",
  "occurred_at": "2026-12-21T09:20:00Z",
  "outcome": "success",
  "actor": { "id": "6f1d…", "name": "admin.test", "ip": "192.0.2.10" },
  "target": { "type": "user", "id": "0b1c…", "name": "c.roux" },
  "after": { "login": "c.roux", "display_name": "Camille Roux", "mail": "c.roux@entreprise.fr" }
}
```

- `type` : l'action du journal d'audit ; `before`, `after` et `details` sont ceux du journal (jamais de
  secret : LibreDS ne les y écrit pas) ;
- `X-LibreDS-Delivery` : numéro de l'envoi, le même à chaque nouvel essai ; `event_id` : numéro de
  l'événement (utile pour ignorer un doublon) ;
- **Tester** envoie un `ping` : `{"type": "ping", "occurred_at": "…", "webhook_id": "…"}` avec
  `X-LibreDS-Delivery: ping`.

Une réponse **2xx** vaut réception. Une redirection n'est pas suivie et compte comme un échec.

### Vérifier la signature

`X-LibreDS-Signature` contient `v1=<signature>` : HMAC-SHA256, en hexadécimal, de
`<X-LibreDS-Timestamp>.<corps brut>` avec le secret. Pendant les 24 heures qui suivent un changement de
secret, l'en-tête porte deux valeurs séparées par une virgule (`v1=<nouveau>,v1=<ancien>`) : acceptez la
requête si l'une d'elles correspond. Refusez un horodatage de plus de 5 minutes (rejeu), et calculez la
signature sur le corps **tel que reçu**, avant de le décoder.

Python :

```python
import hashlib, hmac, time

def verify(secret: str, headers, body: bytes) -> bool:
    ts = headers["X-LibreDS-Timestamp"]
    if abs(time.time() - int(ts)) > 300:
        return False
    want = hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    sigs = [p[3:] for p in headers["X-LibreDS-Signature"].split(",") if p.startswith("v1=")]
    return any(hmac.compare_digest(want, s) for s in sigs)
```

Node.js :

```js
const crypto = require('node:crypto');

function verify(secret, headers, body /* Buffer */) {
  const ts = headers['x-libreds-timestamp'];
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false;
  const want = crypto.createHmac('sha256', secret).update(ts + '.').update(body).digest();
  return headers['x-libreds-signature'].split(',')
    .filter((p) => p.startsWith('v1='))
    .some((p) => {
      const got = Buffer.from(p.slice(3), 'hex');
      return got.length === want.length && crypto.timingSafeEqual(got, want);
    });
}
```

Shell (pour un essai à la main) :

```bash
printf '%s.%s' "$TIMESTAMP" "$(cat body.json)" | openssl dgst -sha256 -hmac "$SECRET" -hex
```

Valeur de contrôle : secret `lds_whs_test`, horodatage `1700000000`, corps `{"type":"ping"}` →
`a1ec13210c5ebc0d008f34db0492da6e4c8f3be9b9a26e84cfa26cb655c1c341`.

### Envois et nouveaux essais

- L'événement est mis en file **dans la même transaction** que le changement : rien n'est perdu si la
  console redémarre. La console principale envoie la file toutes les 2 secondes ; chaque webhook reçoit ses
  événements l'un après l'autre (un événement renvoyé peut arriver après des plus récents), les webhooks en
  parallèle.
- Délai de réponse : 10 secondes. TLS 1.2 au moins. Le proxy HTTP du système (`HTTPS_PROXY`) est utilisé.
- Après un échec : nouvel essai après 1 min, 5 min, 15 min, 1 h, 3 h, 6 h puis 12 h (8 essais, un jour
  environ), puis l'envoi est **abandonné**. Les autres envois du même webhook attendent le même délai.
- Causes affichées : réponse en erreur (code HTTP), redirection, pas de réponse en 10 s, nom introuvable,
  connexion refusée, connexion impossible, erreur TLS, certificat non reconnu, adresse invalide. Le texte des
  erreurs n'est pas gardé.
- **Derniers envois** (fiche du webhook) : état (Livré, En attente, Abandonné), code HTTP, nombre d'essais,
  prochain essai ; **Renvoyer** remet un envoi livré ou abandonné en file. Les envois terminés sont gardés
  30 jours.
- **Suspendre** arrête les envois : les envois déjà en file attendent la réactivation, les événements
  survenus pendant la suspension ne sont pas mis en file.

### Journal d'audit

`webhook.create`, `webhook.update`, `webhook.delete`, `webhook.secret`, `webhook.test` (jamais envoyé aux
webhooks), `webhook.redeliver`. L'adresse y apparaît sans paramètre de requête ; le secret jamais.

### API

| Route | Rôle |
|---|---|
| `GET /api/v1/webhooks`, `POST /api/v1/webhooks` | liste, création (secret renvoyé une fois) |
| `GET`, `PATCH`, `DELETE /api/v1/webhooks/{id}` | lecture, modification, suppression avec ses envois |
| `POST /api/v1/webhooks/{id}/secret` | nouveau secret (l'ancien signe encore 24 h) |
| `POST /api/v1/webhooks/{id}/test` | ping immédiat, résultat dans la réponse |
| `GET /api/v1/webhooks/{id}/deliveries?before=&limit=` | derniers envois |
| `POST /api/v1/webhooks/{id}/deliveries/{delivery}/retry` | renvoyer (`409 delivery_pending` si déjà en file) |

Toutes demandent `webhooks.write` (administrateur global). Erreurs : `422 validation_failed` avec `details.fields`
(`url` : `required`, `invalid`, `credentials`, `https_required`, `too_long` ; `events`, `events.<n>` ;
`ca_certificate` ; `name`), `409 too_many_webhooks`.
