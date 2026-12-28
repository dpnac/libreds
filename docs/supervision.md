# Supervision et export Graylog (GELF)

La page **Supervision** de la console regroupe les alertes de santé, l'export des événements vers Graylog
(ou tout serveur qui accepte le format GELF), l'état du serveur LibreDS et la file de tâches.

## Alertes de santé

La console principale vérifie l'installation chaque minute (première vérification 2 minutes après le
démarrage). Une alerte reste affichée tant que sa cause existe ; elle est marquée résolue dès qu'elle
disparaît. Les alertes résolues restent visibles 24 heures, puis sont effacées au bout de 7 jours.

| Domaine | Alerte | Gravité |
|---|---|---|
| Contrôleurs | installation en échec, injoignable depuis plus de 5 minutes, Samba arrêté, réplication en échec, synchronisation SYSVOL en échec, erreurs signalées par le compagnon | Critique |
| Contrôleurs | version plus ancienne que la console | Attention |
| Contrôleurs | un seul contrôleur (aucun réplica) | Info |
| Certificats | point d'entrée qui expire dans moins de 14 jours (Attention) ou 3 jours (Critique), expiré, émission en échec | Attention / Critique |
| Sauvegardes | dernière sauvegarde en échec (Critique) ou partielle, aucune sauvegarde réussie depuis 7 jours | Critique / Attention |
| Tâches | tâches en échec non acquittées | Attention |
| E-mails | serveur SMTP en échec | Attention |
| Webhooks | webhook en échec depuis au moins 3 essais | Attention |
| Ordinateurs | ordinateurs sans nouvelles depuis 3 jours (Info), politique non appliquée (Attention), mise à jour de l’agent en échec (Attention) | Info / Attention |
| RADIUS / TACACS+ | serveur arrêté ou en erreur sur un contrôleur (après 3 minutes) | Critique |
| SSO | SSO activé sans `libreds-hydra`, Hydra ne répond pas (après 2 minutes) | Critique |
| Export | export Graylog en échec depuis 3 minutes, événements perdus (file pleine) dans les dernières 24 h | Attention |
| Mises à jour | nouvelle version de LibreDS disponible | Info |

Les alertes sont lues par `GET /api/v1/monitoring/alerts` (permission `system.read`) et envoyées dans le flux
« Alertes de santé » de l'export GELF (ouverture, changement de gravité, résolution avec sa durée).

## Export Graylog (GELF)

### Préparer Graylog

Dans Graylog : **System → Inputs**, créez une entrée **GELF TCP** (recommandé) ou **GELF UDP**, port 12201
par défaut. Pour du TLS, cochez *Enable TLS* dans l'entrée et indiquez son certificat et sa clé. Ouvrez le
port depuis la console principale de LibreDS uniquement.

### Configurer LibreDS

**Supervision → Export Graylog (GELF) → Configurer** (administrateur global seulement, permission
`monitoring.export`) :

- **Serveur** : nom ou adresse IP, sans port (par exemple `graylog.entreprise.lan` ou `192.0.2.20`) ;
- **Port** : 12201 par défaut ;
- **Protocole** :
  - **GELF TCP** : messages séparés par un octet nul, connexion gardée ouverte ;
  - **GELF TCP + TLS** : recommandé dès que le serveur n'est pas sur le même réseau ; le certificat est
    vérifié avec les autorités du système, la CA interne de LibreDS et, si besoin, l'autorité collée dans
    le champ prévu (PEM) ;
  - **GELF UDP** : messages compressés (gzip) et découpés en fragments si besoin ; aucun accusé de réception,
    un message est perdu si Graylog est arrêté ;
- **Nom de la source** : valeur du champ `source` dans Graylog (nom de la machine par défaut) ;
- **Flux exportés** (tous par défaut).

**Envoyer un message de test** envoie « LibreDS GELF test message » : cherchez-le dans Graylog. Le test et
chaque modification sont notés dans l'audit (`gelf.test`, `gelf.update`).

### Flux et champs

Chaque message porte les champs GELF standard (`host`, `short_message`, `timestamp`, `level`) et
`_application` = `libreds`, `_stream` = nom du flux. Les champs vides ne sont pas envoyés ; un champ
de plus de 8 Kio est tronqué (« …[truncated] »).

| Flux (`_stream`) | Contenu | Champs principaux |
|---|---|---|
| `audit` | Journal d'audit : chaque action d'administration | `_event_id`, `_action`, `_outcome`, `_actor_name`, `_actor_id`, `_source_ip`, `_user_agent`, `_request_id`, `_target_type`, `_target_id`, `_target_name`, `_details`, `_before`, `_after` |
| `sign_ins` | Journal des connexions : console (`auth.login`), SSO (`sso.sign_in`), accès aux applications (`sso.app_access`) | les champs de l'audit + `_username`, `_reason`, `_method`, `_app`, `_client_id` |
| `attempts` | Tentatives de connexion avec l'identifiant saisi, **comptes inconnus compris** : console, SSO, vérifications des services (`/auth/check` : messagerie…) | `_username`, `_service` (`console`, `sso`, `auth_check`), `_step` (`password`, `mfa`, `kerberos`), `_outcome`, `_reason`, `_source_ip`, `_user_agent`, `_client`, `_client_ip`, `_usage`, `_app_password` |
| `tokens` | Requêtes refusées pour un jeton invalide ou expiré | `_token_kind` (`auth_client`, `device`, `controller`, `service_account`, `enrollment`, `controller_enrollment`, `oauth_client`), `_token_id`, `_client_id`, `_path`, `_http_method`, `_source_ip`, `_user_agent` |
| `health` | Alertes de santé | `_alert`, `_alert_kind`, `_subject`, `_severity`, `_domain`, `_state` (`raised`, `resolved`), `_details`, `_duration_seconds` |
| `network` | Authentifications RADIUS et TACACS+ | `_protocol`, `_controller`, `_username`, `_result`, `_reason`, `_rule`, RADIUS : `_client`, `_mac`, `_method`, `_vlan` ; TACACS+ : `_device`, `_source_ip`, `_kind`, `_privilege`, `_command` |

Niveaux : 6 (info) pour un succès ; 4 (warning) pour une connexion, une tentative, un jeton ou une
authentification réseau refusés et pour une alerte « Attention » ; 5 (notice) pour une action d'audit en échec
et pour une alerte résolue ; 2 (critical) pour une alerte « Critique ».

**Aucun secret n'est envoyé** : ni mot de passe, ni code, ni jeton. D'un jeton refusé, seul son identifiant
public est gardé quand le format en contient un (`lds_dev_ABCDEFGH`, par exemple), sinon son préfixe
(`lds_svc_`), sinon rien. Pour un client OAuth refusé, seul le Client ID est envoyé.

### Recherches utiles dans Graylog

- Essais sur un même compte : `_stream:attempts AND _outcome:failure AND _username:jean.dupont`
- Essais sur des comptes inexistants : `_stream:attempts AND _reason:invalid_credentials` puis regroupez par
  `_username` et `_source_ip`
- Mots de passe testés sur la messagerie : `_stream:attempts AND _service:auth_check AND _outcome:failure`
- Jetons refusés : `_stream:tokens`, regroupés par `_source_ip` et `_token_kind`
- Alertes critiques ouvertes : `_stream:health AND _state:raised AND level:2`

### Limites et fiabilité

- Les événements passent par une file d'attente en base, remplie dans la transaction de l'audit, de RADIUS et
  de TACACS+ : rien n'est perdu si Graylog est arrêté ; l'envoi reprend automatiquement (nouvel essai après
  5 s, 15 s, 30 s, 1 min, 2 min puis toutes les 5 min).
- La file garde au plus **100 000 événements** ; au-delà, les plus anciens sont abandonnés et comptés
  (« Perdus » dans la console, alerte `gelf_dropped`).
- Seule la console principale envoie ; un réplica remplit la même file (base partagée).
- Tentatives et mauvais jetons : 60 messages par minute au plus par flux et par adresse ; les suivants sont
  comptés et le premier message envoyé ensuite pour cette adresse porte `_suppressed` (nombre de messages non
  envoyés).
- Arrêter l'export vide la file ; retirer un flux efface ses événements en attente.

## API

| Route | Permission | Rôle |
|---|---|---|
| `GET /api/v1/monitoring/alerts` | `system.read` | Alertes ouvertes et résolues depuis 24 h |
| `GET /api/v1/monitoring/gelf` | `system.read` | Réglages et état de l'export (`status.state` : `off`, `waiting`, `ok`, `failing`) |
| `PUT /api/v1/monitoring/gelf` | `monitoring.export` | Modifier les réglages (champs absents inchangés) |
| `POST /api/v1/monitoring/gelf/test` | `monitoring.export` | Envoyer un message de test (`409 gelf_not_configured` sans serveur) |

Erreurs d'envoi (`last_error`, résultat du test) : `dns`, `refused`, `timeout`, `tls`, `tls_certificate`,
`connection`, `too_large`.
