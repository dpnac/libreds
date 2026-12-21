# LibreDS 0.16.0 — notes de version

**Supervision et export Graylog (GELF)** : alertes de santé dans la console et export des événements de
sécurité vers Graylog (ou tout serveur GELF). Migration `0051`. Documentation : [supervision.md](supervision.md).

## Console

- Page **Supervision** :
  - tableau **Alertes** (Gravité Critique / Attention / Info, Alerte, Domaine, Depuis) et alertes résolues
    depuis 24 h ;
  - carte **Export Graylog (GELF)** : destination, protocole, flux exportés, dernier envoi, erreur, événements
    perdus ; boutons **Configurer**, **Activer / Arrêter** et **Envoyer un message de test**.

## Alertes de santé

- Vérifiées chaque minute par la console principale : contrôleurs (injoignable, Samba arrêté, réplication,
  SYSVOL, version), certificats des points d'entrée, sauvegardes, tâches en échec, e-mails, webhooks,
  ordinateurs silencieux ou en erreur, RADIUS / TACACS+, SSO, export Graylog, mise à jour disponible.
- Une alerte se résout seule quand sa cause disparaît.

## Export GELF

- Transports **TCP**, **TCP + TLS** (autorités du système, CA interne ou autorité fournie) et **UDP**
  (compression et fragments).
- Six flux au choix : journal d'audit, journal des connexions, **tentatives de connexion avec l'identifiant
  saisi** (comptes inconnus compris : console, SSO, vérifications `/auth/check` des services), **mauvais
  jetons** (API, agents, compagnons, jetons d'inscription, clients OAuth refusés par `/oauth2/token`),
  alertes de santé, RADIUS / TACACS+.
- File d'attente en base (100 000 événements au plus), reprise automatique, envoi par la console principale ;
  60 messages par minute et par adresse au plus pour les tentatives et les jetons (`_suppressed`).
- Aucun secret envoyé : d'un jeton refusé, seul son identifiant public ou son préfixe.

## API

- `GET /api/v1/monitoring/alerts` et `GET /api/v1/monitoring/gelf` (`system.read`).
- `PUT /api/v1/monitoring/gelf` et `POST /api/v1/monitoring/gelf/test` (`monitoring.export`, administrateur
  global seulement) ; audit `gelf.update`, `gelf.test`.

## Mise à jour

```bash
sudo apt update && sudo apt upgrade
```

L'export est arrêté par défaut : configurez-le depuis **Supervision**.
