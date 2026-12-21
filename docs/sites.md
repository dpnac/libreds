# Sites et réplication

Page **Infrastructure › Sites et réplication** de la console (`/sites`). Elle pilote la topologie Active
Directory de Samba : où sont les contrôleurs (sites), quels réseaux chaque site sert (sous-réseaux),
quels sites répliquent ensemble (liens de site), et l'état de la réplication entre contrôleurs.

## Pourquoi des sites

Un poste Windows ou Linux (SSSD) cherche son site d'après son adresse IP, grâce aux **sous-réseaux** :
il utilise en priorité les contrôleurs de ce site (ouverture de session, Kerberos, LDAP, GPO). Sans
sous-réseau correspondant, il prend n'importe quel contrôleur du domaine.

Avec un seul site (`Default-First-Site-Name` créé à l'installation), rien n'est à faire. Dès que les
contrôleurs sont dans des lieux différents (siège, centre de données, agence), créez un site par lieu,
associez-y ses réseaux et placez chaque contrôleur dans son site.

## Topologie

| Objet | Règles |
|---|---|
| Site | Nom : lettres, chiffres et tirets (63 caractères au plus). Supprimable seulement vide (ni contrôleur ni sous-réseau) ; il est retiré de ses liens de site. Renommé, les liens suivent. |
| Sous-réseau | IPv4 ou IPv6 en notation CIDR, adresse de réseau (bits d'hôte à zéro), `/8` au moins en IPv4 et `/16` en IPv6 ; un site, un emplacement et une description facultatifs. |
| Lien de site | Deux sites au moins ; **coût** 1 à 32 767 (le chemin le moins coûteux est préféré) ; **intervalle** de réplication 15 min à 7 jours, multiple de 15 min. |
| Contrôleur | Placé dans un site par **Changer de site** (déplacement de son objet serveur). |

Garde-fou : un changement qui laisserait un site contenant des contrôleurs sans lien de site vers les
autres sites à contrôleurs est refusé (`409 site_unlinked`, sites concernés dans `details.sites`) : sa
réplication s'arrêterait. Créez d'abord le lien, puis déplacez le contrôleur. Un domaine à un seul
contrôleur n'est pas concerné.

Les connexions de réplication sont calculées par le **KCC** de Samba à partir des sites et des liens :
LibreDS ne crée pas de connexion manuelle.

## Réplication

L'onglet **Réplication** reprend les liens entrants remontés chaque minute par le compagnon de chaque
contrôleur (`samba-tool drs showrepl`) : source, destination, partitions (Domaine, Configuration,
Schéma, DNS du domaine, DNS de la forêt), dernière réplication réussie, état et erreur.

**Forcer la réplication** demande au compagnon du contrôleur de destination de tirer toutes les
partitions depuis la source tout de suite (`samba-tool drs replicate 127.0.0.1 <source> <partition>`).
La tâche apparaît aussi dans **Contrôleurs de domaine** (« Réplication forcée ») avec son journal ; l'état
est mis à jour juste après.

## Rôles FSMO

La carte **Rôles FSMO** indique le contrôleur qui détient les cinq rôles (schéma, attribution des noms de
domaine, RID, émulateur PDC, infrastructure). **Transférer vers …** les fait passer sur un autre
contrôleur actif (`samba-tool fsmo transfer --role=all` lancé par son compagnon, rôles des partitions
DNS compris), par exemple avant une maintenance longue. Le détenteur actuel doit rester joignable : ce
n'est pas une saisie forcée (`seize`), à faire à la main seulement si l'ancien détenteur est perdu pour de
bon. Le transfert demande un code de double authentification de l'administrateur.

La source de **SYSVOL** (copie rsync chiffrée des stratégies de groupe et scripts) reste le contrôleur
principal de LibreDS, quel que soit le détenteur des rôles FSMO.

## Prérequis

- Réplication forcée et transfert FSMO : `libreds-dc` 0.17.0 ou plus récent sur le contrôleur concerné
  (sinon `409 companion_outdated`). Une même action déjà en attente est refusée (`409 job_pending`).
- Lecture : permission `system.read`. Modifications et actions : `settings.write`.

## API

| Route | Permission | Audit |
|---|---|---|
| `GET /api/v1/sites` | `system.read` | — |
| `POST /api/v1/sites`, `PUT`/`DELETE /api/v1/sites/{id}` | `settings.write` | `site.create`, `site.update`, `site.delete` |
| `POST /api/v1/sites/{id}/controllers` (`dns_host_name`) | `settings.write` | `site.move_controller` |
| `POST /api/v1/sites/subnets`, `PUT`/`DELETE /api/v1/sites/subnets/{id}` | `settings.write` | `subnet.*` |
| `POST /api/v1/sites/links`, `PUT`/`DELETE /api/v1/sites/links/{id}` | `settings.write` | `site_link.*` |
| `POST /api/v1/controllers/{id}/replicate` (`source`) | `settings.write` | `dc.replicate` |
| `POST /api/v1/controllers/{id}/fsmo` (`current_code`) | `settings.write`, administrateur avec TOTP | `dc.fsmo_transfer` |

Exemple :

```bash
curl -s -H "Authorization: Bearer $TOKEN" https://console.entreprise.fr/api/v1/sites | jq '.subnets[] | [.prefix, .site_id]'
```
