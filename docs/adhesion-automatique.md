# Adhésion automatique

Un groupe à adhésion automatique a ses membres tenus à jour par LibreDS d'après une **règle** : les comptes
qui correspondent aux conditions y sont ajoutés, les membres qui n'y correspondent plus en sont retirés.
Exemples : « tous les comptes actifs du service Ventes », « toutes les personnes basées à Lyon ou rangées
dans l'OU Lyon », « les stagiaires et les alternants ».

Page de la console : **Politiques → Adhésion automatique**.

## Règles

Une règle par groupe. Elle comprend :

- le **groupe** (sécurité ou diffusion) ;
- une **combinaison** : toutes les conditions (ET) ou au moins une (OU) ;
- de 1 à 20 **conditions** « attribut, opérateur, valeur(s) » ;
- une description et un état (activée ou non).

| Attribut | Attribut AD | Opérateurs |
|---|---|---|
| Service | `department` | est égal à, est différent de, commence par, contient, fait partie de, ne fait pas partie de, est vide, n'est pas vide |
| Fonction | `title` | idem |
| Société | `company` | idem |
| Bureau | `physicalDeliveryOfficeName` | idem |
| Ville | `l` | idem |
| Pays | `co` | idem |
| Type d'employé | `employeeType` | idem |
| Domaine de l'e-mail | `mail` (partie après `@`) | est égal à, est différent de, fait partie de, ne fait pas partie de, est vide, n'est pas vide |
| Unité d'organisation | emplacement du compte | est dans, n'est pas dans (sous-OU comprises) |
| État du compte | `userAccountControl`, `accountExpires` | actif (ni désactivé ni expiré) ou désactivé / expiré |

Les comparaisons ignorent les majuscules et les espaces en tête et en fin ; un attribut absent vaut vide.
« Fait partie de » prend jusqu'à 50 valeurs (une par ligne dans la console). Les OU sont désignées par leur
GUID : une OU renommée ou déplacée reste dans la règle.

Les attributs Société, Bureau, Ville, Pays et Type d'employé se renseignent dans la fiche de l'utilisateur
(**Modifier**) ou par l'API ; 64 caractères au plus.

## Évaluation

- À l'enregistrement d'une règle activée : appliquée tout de suite (le résultat est affiché).
- À chaque changement d'un compte dans LibreDS (création, modification, déplacement, désactivation,
  départ, changement d'OU), après 3 secondes de calme.
- Toutes les 5 minutes, pour les changements faits hors de LibreDS (outils RSAT, `samba-tool`).
- Sur demande : bouton **Réévaluer**.

L'évaluation tourne sur la console principale. Les ajouts et retraits sont faits par lots, et chaque
évaluation qui change des membres est tracée dans l'audit (`auto_group.sync`, avec les comptes ajoutés et
retirés).

**Aperçu** : avant d'enregistrer, la console calcule le nombre de comptes qui correspondent et la liste
des ajouts et retraits, sans rien modifier.

## Règles de prudence

- Les membres d'un groupe géré ne se modifient plus à la main (`409 managed_group`) ; la page Groupes et la
  fiche utilisateur n'en proposent plus l'ajout ni le retrait. Une nouvelle personne créée avec un groupe
  géré parmi ses groupes n'y est pas ajoutée directement : la règle s'en charge.
- Un groupe intégré (Domain Users…), un groupe d'administration (Domain Admins, Enterprise Admins,
  Administrators, Account Operators…) ou un groupe membre de l'un d'eux, même indirectement, ne peut pas
  être géré : les accès privilégiés restent attribués à la main. Si un groupe géré devient membre d'un
  groupe d'administration, la règle est suspendue (erreur `privileged`) sans rien changer.
- Les comptes intégrés (Administrator, Guest, krbtgt…) et les boîtes partagées ne sont jamais ajoutés.
  Tout autre membre qui ne correspond pas (groupes imbriqués, ordinateurs) est retiré.
- Une erreur ne change rien : groupe disparu (`group_missing`), OU disparue (`unknown_ou`), annuaire
  injoignable (`directory`), ou annuaire qui ne renvoie aucun compte (`no_accounts` : jamais de groupe
  vidé par accident). L'erreur s'affiche dans la liste et n'est tracée qu'à son apparition.
- **Désactiver** une règle laisse les membres en place et rend le groupe modifiable à la main ; la
  **supprimer** aussi. Supprimer le groupe supprime sa règle.

Pour retirer les comptes désactivés d'un groupe, ajoutez la condition « État du compte : actif ». Sans elle,
un compte désactivé qui garde ses attributs reste membre.

## API

| Route | Permission | Rôle |
|---|---|---|
| `GET /api/v1/auto-groups` | `users.read` | règles et état de leur dernière évaluation |
| `POST /api/v1/auto-groups/preview` | `users.read` | aperçu d'une règle sans rien modifier |
| `GET /api/v1/auto-groups/{id}` | `users.read` | une règle (`id` = GUID du groupe) |
| `POST /api/v1/auto-groups` | `groups.write` | créer la règle d'un groupe (appliquée si activée) |
| `PATCH /api/v1/auto-groups/{id}` | `groups.write` | modifier (appliquée si activée) |
| `DELETE /api/v1/auto-groups/{id}` | `groups.write` | supprimer (les membres restent) |
| `POST /api/v1/auto-groups/{id}/sync` | `groups.write` | réévaluer tout de suite |

Exemple :

```json
{
  "group_id": "0b1c2d3e-0000-4000-8000-000000000001",
  "description": "Comptes actifs du service Ventes",
  "match": "all",
  "enabled": true,
  "conditions": [
    { "attribute": "department", "operator": "equals", "values": ["Ventes"] },
    { "attribute": "state", "operator": "equals", "values": ["enabled"] }
  ]
}
```

Attributs : `department`, `title`, `company`, `office`, `city`, `country`, `employee_type`, `mail_domain`,
`ou`, `state`. Opérateurs : `equals`, `not_equals`, `starts_with`, `contains`, `in`, `not_in`, `empty`,
`not_empty`, `under`, `not_under`. `GET /groups` indique `auto_membership: true` pour un groupe géré.

Audit : `auto_group.create`, `auto_group.update`, `auto_group.delete`, `auto_group.sync`.
