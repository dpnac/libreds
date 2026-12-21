# LibreDS 0.12.0 — notes de version

**Accès conditionnel** : des règles évaluées à chaque connexion au SSO (Mon espace et applications),
après le mot de passe. Selon le réseau, l'adresse ou le poste, elles exigent la double authentification,
une carte à puce, ou refusent la connexion. La console d'administration n'est pas concernée : elle garde son
TOTP obligatoire. Migration `0046`. Documentation : [acces-conditionnel.md](acces-conditionnel.md).

## Console

- Nouvelle page **Politiques → Accès conditionnel** :
  - onglet **Règles** : utilisateurs (tous ou des groupes, avec des groupes exclus), cibles (toutes les
    applications et Mon espace, ou une liste), condition, action et état ;
  - onglet **Réseaux nommés** : plages d'adresses IPv4 / IPv6, une par ligne.
- Conditions : toujours, hors des réseaux nommés, depuis les réseaux nommés, **adresse inhabituelle** (aucune
  connexion réussie du compte depuis cette adresse en 30 jours, /64 en IPv6), **poste hors domaine** (pas de
  connexion Kerberos d'un ordinateur du domaine).
- Actions : **double authentification** (TOTP, code de secours ou carte), **carte à puce**, **bloquer** ; la
  plus stricte l'emporte.
- Une nouvelle règle est en **rapport seul** : notée dans le journal sans rien changer, à activer ensuite.
  Une règle qui bloquerait tout le monde, sans groupe exclu, est signalée.
- **Journal des connexions** : nouvelle colonne **Accès conditionnel** (règle et résultat, y compris
  « aurait bloqué » pour les règles en rapport) et nouvelles raisons d'échec.

## Connexion des utilisateurs

- Une application qui exige la double authentification alors que la session n'a que le mot de passe
  demande le code TOTP (ou son enregistrement) puis s'ouvre.
- « Carte à puce exigée » propose la connexion par carte ; « Connexion impossible » explique le refus.
- Une demande sans interaction (`prompt=none`) revient à l'application : `access_denied` pour un blocage,
  `interaction_required` pour une méthode plus forte.

## API

- `GET /api/v1/policies/conditional-access` (`sso.read`) ;
  `POST /api/v1/policies/conditional-access/rules`, `PATCH|DELETE …/rules/{id}`,
  `POST /api/v1/policies/conditional-access/networks`, `PATCH|DELETE …/networks/{id}` (`policies.write`) ;
  audit `ca_rule.*`, `ca_network.*`.
- Connexion SSO : `403 conditional_access_blocked`, `403 certificate_required`,
  `409 step_up_required` (`details.stage`).
- `GET /api/v1/sign-ins` : champ `conditional_access` de chaque connexion.
- Supprimer une application la retire des règles ; une règle sans cible restante est désactivée.

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```

Derrière un reverse proxy, vérifiez que `http.trusted_proxies` le contient avant de créer des règles
sur les réseaux ou les adresses : sinon toutes les connexions ont l'adresse du proxy.
