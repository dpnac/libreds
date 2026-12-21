# Accès conditionnel

Des règles évaluées par LibreDS à chaque connexion à l'**authentification unique** (SSO), après le mot
de passe : selon le réseau d'où vient la connexion, l'adresse ou le poste, LibreDS **exige la double
authentification**, **exige une carte à puce** ou **refuse** la connexion.

Les règles s'appliquent :

- à **Mon espace** (la page self-service des utilisateurs) ;
- aux **applications SSO** (clients OpenID Connect), à chaque ouverture d'une application.

La **console d'administration n'est pas concernée** : elle exige toujours son propre mot de passe et son
TOTP. Les mots de passe d'application (messagerie), RADIUS, TACACS+ et SSH ne passent pas par le SSO et
ne sont pas concernés non plus.

Page **Politiques → Accès conditionnel** (lecture : `sso.read` ; modification : `policies.write`).

## Règles

Une règle indique :

| Élément | Valeurs |
|---|---|
| **Utilisateurs** | tous, ou des groupes (membres des groupes imbriqués compris) ; avec des groupes **exclus**, toujours prioritaires |
| **Cibles** | toutes les applications et Mon espace, ou une liste : des applications et/ou Mon espace |
| **Condition** | toujours · hors des réseaux nommés choisis · depuis les réseaux nommés choisis · adresse inhabituelle · poste hors domaine |
| **Action** | exiger la double authentification · exiger une carte à puce · bloquer |
| **État** | activée · **rapport seul** (par défaut) · désactivée |

Une connexion est concernée par une règle si le compte est dans les utilisateurs (et dans aucun groupe
exclu), si la cible en fait partie et si la condition est vraie. Quand plusieurs règles s'appliquent, la plus
stricte l'emporte : **bloquer**, puis **carte à puce**, puis **double authentification**.

Les comptes de service (OU sans connexion SSO) ne se connectent jamais au SSO : les règles ne les
concernent pas.

### Conditions

- **Toujours** : la règle s'applique à toute connexion.
- **Hors des réseaux nommés** / **depuis les réseaux nommés** : l'adresse de la connexion est comparée aux
  plages des réseaux choisis (voir plus bas).
- **Adresse inhabituelle** : aucune connexion SSO **réussie** de ce compte n'est venue de cette adresse
  pendant les **30 jours** précédents (en IPv6, le préfixe /64 compte comme une seule adresse). Un compte
  qui ne s'est jamais connecté a donc toujours une adresse inhabituelle : préférez l'action « double
  authentification » à « bloquer » pour cette condition.
- **Poste hors domaine** : la session n'a pas été ouverte par la **connexion Kerberos** d'un ordinateur
  joint au domaine (connexion transparente du SSO). Une connexion par mot de passe ou par carte depuis un
  poste du domaine compte donc comme « hors domaine ». La conformité des appareils viendra plus tard.

### Actions

- **Double authentification** : la connexion doit avoir utilisé un code TOTP, un code de secours ou une
  carte à puce. Si la session n'a que le mot de passe (une règle d'application s'applique alors que Mon
  espace n'en demandait pas), le code est demandé à ce moment-là, puis l'application s'ouvre ; un
  utilisateur sans TOTP est invité à l'enregistrer.
- **Carte à puce** : la connexion doit avoir été faite **par carte** (certificat d'une carte ou d'un token,
  voir [cartes à puce](cartes-a-puce.md)) ; un fichier `.p12` ne suffit pas. L'utilisateur voit
  « Carte à puce exigée » et un bouton pour se connecter avec sa carte.
- **Bloquer** : la connexion est refusée (« Connexion impossible ») ; pour Mon espace, la session SSO est
  fermée.

Une application ouverte **sans interaction** (`prompt=none`) ne montre rien : un blocage revient à
l'application en `access_denied`, une méthode plus forte exigée en `interaction_required`.

### Mode rapport

Une nouvelle règle est en **rapport seul** : elle est évaluée et notée dans le journal des connexions
(« Aurait bloqué (rapport) », « … aurait été exigée (rapport) ») sans rien changer. Laissez-la ainsi
quelques jours, vérifiez dans **Journal des connexions** qui elle aurait touché, puis activez-la. La page
signale les règles encore en rapport.

### Ne pas se bloquer soi-même

- Gardez un **groupe d'urgence** (deux comptes au plus, mots de passe forts et TOTP, rangés en lieu sûr)
  exclu de toutes les règles « bloquer ».
- La console d'administration n'étant pas concernée, un administrateur peut toujours corriger une règle,
  même si son compte de l'annuaire est bloqué au SSO.
- Une règle activée qui bloque toujours tous les utilisateurs, sans groupe exclu, est signalée et demande
  une confirmation.

## Réseaux nommés

Onglet **Réseaux nommés** : un nom, une description et des plages, une par ligne, en notation CIDR
(`203.0.113.0/24`, `2001:db8:10::/48`) ou en adresse seule ; 100 plages au plus. Un réseau utilisé par une
règle ne peut pas être supprimé.

L'adresse testée est celle que voit la console :

- connexions venant d'Internet : déclarez les **adresses publiques** de sortie de vos sites ;
- VPN : la plage que le VPN attribue (si le trafic arrive par le tunnel) ;
- derrière un **reverse proxy**, déclarez-le dans `http.trusted_proxies` de `/etc/libreds/libreds.yaml` :
  LibreDS lit alors l'adresse du client dans `X-Forwarded-For`. Sans cela, toutes les connexions ont
  l'adresse du proxy. Une connexion relayée par un réplica garde l'adresse du client.

## Journal des connexions

Chaque connexion à Mon espace (`sso.sign_in`) et à une application (`sso.app_access`) garde le résultat
des règles qui la concernaient : règle, action, mode rapport et résultat (`satisfied`, `required`,
`blocked`). La colonne **Accès conditionnel** du journal les affiche ; les échecs ont pour raison
« bloquée par l'accès conditionnel », « carte à puce exigée » ou « double authentification demandée ».

## API

- `GET /api/v1/policies/conditional-access` → `{rules, networks}` (`sso.read`).
- `POST /api/v1/policies/conditional-access/rules`, `PATCH|DELETE …/rules/{id}` (`policies.write`).
- `POST /api/v1/policies/conditional-access/networks`, `PATCH|DELETE …/networks/{id}` (`policies.write`,
  `409 network_in_use`).
- Cible Mon espace dans `apps` : `libreds:account`. Supprimer une application la retire des règles ; une
  règle qui n'a plus de cible est désactivée.
- Audit : `ca_rule.create|update|delete`, `ca_network.create|update|delete`.
- Connexion : `403 conditional_access_blocked`, `403 certificate_required`, `409 step_up_required`
  (`details.stage` = `mfa` ou `enroll`).
