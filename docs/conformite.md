# Conformité (RGPD, NIS2)

La page **Administration › Conformité (RGPD, NIS2)** réunit trois fonctions :

- un **journal d'audit infalsifiable** : chaîne d'empreintes vérifiable, points d'ancrage signés ;
- des **durées de conservation** par famille de journaux, appliquées chaque jour ;
- les **demandes des personnes** (droit d'accès, droit à l'effacement) avec leur échéance.

Tout fonctionne sur la console principale. Migration `0054`.

## Journal d'audit infalsifiable

### Chaîne d'empreintes

Chaque événement du journal d'audit est scellé dans une chaîne, dans l'ordre où il est scellé
(quelques secondes après son écriture) :

```
maillon n = SHA-256(maillon n-1, n, événement)
```

L'empreinte couvre l'identifiant de l'événement, sa date à la microseconde, l'action, le type et
l'identifiant de la cible, le résultat, l'identifiant de la requête et l'auteur (identifiant). Les
champs qui peuvent nommer une personne (nom de l'auteur, adresse IP, navigateur, nom de la cible,
valeurs avant/après, détails) sont couverts par une empreinte intermédiaire salée : elle permet de les
pseudonymiser après une demande d'effacement sans casser la chaîne.

La base refuse toute modification d'un événement d'audit et toute suppression, sauf pendant une purge
ou un effacement de LibreDS. Une modification faite malgré tout (par exemple par un compte PostgreSQL
privilégié) est trouvée à la vérification :

| Anomalie | Signification |
|---|---|
| événement modifié | un champ d'un événement ne correspond plus à son empreinte |
| maillon de la chaîne modifié | la table des maillons a été changée |
| événement supprimé | un maillon manque au milieu de la chaîne |
| derniers événements supprimés | la chaîne s'arrête avant la tête notée |
| événement hors de la chaîne | un événement ancien n'a pas de maillon |
| point d'ancrage invalide | signature fausse, ou ancrage qui ne correspond plus à la chaîne |
| effacement sans demande correspondante | un événement est marqué pseudonymisé sans demande d'effacement close |

La vérification complète a lieu chaque jour ; **Vérifier maintenant** la relance. Une anomalie ouvre
l'alerte critique « Journal d'audit : la vérification a trouvé … anomalie(s) » dans **Supervision**
(transmise à Graylog si l'export est actif). Des événements qui attendent leur scellement depuis plus
de 15 minutes ouvrent une alerte « Attention ».

### Points d'ancrage

La chaîne seule ne protège pas contre la réécriture complète de la base. Chaque jour, LibreDS signe un
**point d'ancrage** (numéro et empreinte du dernier maillon, date) avec une clé Ed25519 propre à
l'installation (scellée par la clé maîtresse). L'ancrage quotidien est enregistré comme événement
d'audit `audit.anchor` : il part vers Graylog (flux « Audit ») et vers les webhooks abonnés à
`audit.*`. Gardé hors du serveur, il prouve l'état de la chaîne à cette date.

Le message signé est, en UTF-8, avec un saut de ligne final :

```
libreds-audit-anchor-v1
daily
<numéro du maillon>
<empreinte en hexadécimal>
<date RFC 3339 UTC, à la seconde>
```

Vérification hors de LibreDS, à partir des détails d'un événement `audit.anchor` reçu par Graylog ou
par un webhook (`seq`, `hash`, `signed_at`, `signature` en base64) et de la clé publique copiée depuis
la page (bouton **Copier (PEM)**, enregistrée dans `ancrage.pem`) :

```bash
printf 'libreds-audit-anchor-v1\ndaily\n%s\n%s\n%s\n' "$SEQ" "$HASH" "$SIGNED_AT" > ancrage.txt
```

```bash
echo "$SIGNATURE" | base64 -d > ancrage.sig
```

```bash
openssl pkeyutl -verify -pubin -inkey ancrage.pem -rawin -in ancrage.txt -sigfile ancrage.sig
```

`Signature Verified Successfully` : l'ancrage a bien été signé par cette installation. Comparez ensuite
son empreinte avec celle du même maillon dans la liste des points d'ancrage de la console
(`GET /api/v1/compliance/anchors`) : une différence montre une chaîne réécrite depuis.

La clé publique est aussi renvoyée par `GET /api/v1/compliance` (`chain.public_key`, empreinte
`chain.fingerprint`, également présente dans chaque ancrage sous `key`).

### Purge

Avant de supprimer des événements d'audit expirés, LibreDS signe un **ancrage de purge** sur le dernier
maillon supprimé ; la vérification repart de lui. Les 20 derniers ancrages de purge sont gardés.

## Conservation

| Groupe | Contenu | Défaut | Limites |
|---|---|---|---|
| Audit et connexions | journal d'audit (actions, connexions à la console et au SSO), demandes des personnes closes | 1 an | 90 jours – 10 ans |
| RADIUS et TACACS+ | authentifications, comptabilité, commandes | 90 jours | 7 jours – 10 ans |
| Envois et alertes | envois des webhooks, file d'export Graylog, alertes de santé résolues, historique des mises à jour et des sauvegardes | 30 jours | 7 jours – 10 ans |

Durées modifiables par la permission `settings.write` (audit `retention.update`). La purge a lieu une
fois par jour, la première 24 heures après l'installation de la 0.20.0 (audit `retention.purge` avec le nombre de lignes supprimées). Ne sont jamais supprimés :
la dernière sauvegarde réussie, une sauvegarde encore présente sur le serveur, une mise à jour en cours,
une demande d'effacement close (elle explique les événements pseudonymisés).

Les archives de sauvegarde suivent leur propre conservation (page **Sauvegardes**) ; les données déjà
envoyées à Graylog ou aux webhooks suivent celle de ces outils.

## Demandes des personnes

Permission `privacy.manage` (administrateurs globaux seulement). Une demande est enregistrée avec :

- son type : **Accès (export des données)** ou **Effacement** ;
- le compte de l'annuaire, facultatif (présent pour un accès, supprimé et encore dans la corbeille pour
  un effacement) : ses identifiants, adresses et noms sont repris ;
- d'autres identifiants (30 au plus) : identifiant, adresse e-mail, nom complet ;
- la date de réception (par défaut aujourd'hui) et des notes.

L'échéance est d'un mois après la réception, prolongeable une fois jusqu'à trois mois avec un motif
(RGPD, art. 12). Les demandes à moins de 7 jours de leur échéance ouvrent une alerte « Info », celles en
retard une alerte « Attention ».

### Accès

**Exporter les données (JSON)** télécharge ce que LibreDS garde sur la personne : compte de l'annuaire
(attributs et groupes) s'il existe encore, mots de passe d'application, sessions, facteurs de double
authentification, clés et certificats SSH, cartes à puce, demandes d'élévation (jamais de secret),
événements d'audit, RADIUS et TACACS+ qui citent ses identifiants (10 000 lignes au plus par partie,
signalé par `truncated`). Une fois le fichier remis, **Marquer comme traitée** close la demande.

### Effacement

Préalables, vérifiés par LibreDS :

1. le compte a été supprimé de l'annuaire (page **Utilisateurs**) ;
2. aucun autre compte de l'annuaire ne porte un des identifiants (sinon retirez-le de la demande) ;
3. aucun compte d'administration de la console ne porte ces identifiants.

**Effacer…**, confirmé par un code de votre double authentification :

- supprime les données propres à la personne : mots de passe d'application, sessions, facteurs de
  double authentification, clés SSH, certificats SSH expirés, cartes à puce (certificats en cours
  révoqués), codes d'enrôlement, échecs de connexion ;
- vide la copie de la corbeille de LibreDS ;
- remplace dans les journaux (audit, RADIUS, TACACS+, alertes, noms des auteurs dans les autres tables)
  chaque identifiant par un **pseudonyme stable** (`anonyme-` suivi de 10 caractères), le même pour
  toutes les demandes de cette personne ; les prénom, nom, téléphone, fonction et autres attributs du
  compte sont vidés dans les événements qui le concernent ; l'adresse IP et le navigateur sont retirés
  de ses connexions et de ses actions ;
- close la demande : la personne n'y est plus désignée que par le pseudonyme. L'audit `privacy.erase`
  ne contient que le pseudonyme et les nombres de lignes.

La chaîne d'audit reste vérifiable : les événements pseudonymisés sont comptés à part par la
vérification.

### Limites

- Samba garde l'objet supprimé (identifiant de connexion, SID) jusqu'à la fin de sa durée de vie
  (180 jours par défaut) ; il disparaît ensuite seul.
- Les sauvegardes déjà faites, et les événements déjà transmis à Graylog ou aux webhooks, ne sont pas
  modifiés : ils suivent leur propre durée de conservation, à indiquer dans le registre des traitements.
- Les identifiants techniques (GUID, SID) restent dans les journaux : ils ne désignent plus personne une
  fois l'objet de l'annuaire disparu.
- Un identifiant de moins de 3 caractères est refusé ; un identifiant n'est remplacé que comme mot entier
  (`jdupont` ne touche pas `jdupont2`).

## API

| Route | Permission |
|---|---|
| `GET /api/v1/compliance` | `audit.read` |
| `POST /api/v1/compliance/verify` | `audit.read` |
| `GET /api/v1/compliance/anchors` | `audit.read` |
| `PUT /api/v1/compliance/retention` | `settings.write` |
| `GET`, `POST /api/v1/privacy/requests` | `privacy.manage` |
| `GET`, `PATCH /api/v1/privacy/requests/{id}` | `privacy.manage` |
| `POST /api/v1/privacy/requests/{id}/extend` · `reject` · `complete` · `export` · `erase` | `privacy.manage` |

Détails dans l'explorateur d'API de la console (**API & webhooks**).
