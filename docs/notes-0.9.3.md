# LibreDS 0.9.3 — notes de version

La page **Groupes** se lit mieux : filtres par type et une carte par sorte de groupe. Pas de migration.

## Groupes

- **Filtres** en tête de liste, avec leur nombre : *Tous*, *Sécurité*, *Diffusion* et *Sans membre* (aucun
  membre effectif, imbrications comprises). Ils s'ajoutent à la recherche (nom, description, adresse) et à la
  case *Groupes intégrés*.
- **Une carte par type**, triée par nom :
  - *Groupes de sécurité* (droits et accès : applications SSO, règles d'accès, sudo, RADIUS, rôles), sans
    colonne d'adresse ;
  - *Groupes de diffusion* (listes de messagerie), avec leur adresse ;
  - *Groupes intégrés* (créés par Active Directory), à part, quand la case est cochée.
- Un groupe sans membre est signalé par **Aucun membre**.
- Sur mobile, l'adresse et le nombre de membres restent visibles sous le nom du groupe.

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```

Les contrôleurs n'ont pas besoin d'être mis à jour.
