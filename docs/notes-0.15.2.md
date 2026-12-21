# LibreDS 0.15.2 — notes de version

Correction des comptes de service et nouvelle permission pour les scripts qui inscrivent des serveurs. Sans
migration ; seule la console change.

## Corrections

- **Comptes de service : toute modification échouait** (`500 internal error`) depuis leur arrivée : l'entrée
  d'audit recevait comme auteur un identifiant qui n'est pas celui d'un administrateur, et la base la refusait,
  annulant la modification. Seules les lectures fonctionnaient. L'audit note désormais le nom du compte de service
  comme auteur.

## Nouveautés

- **Permission `devices.enroll`** : créer (`POST /api/v1/devices/tokens`) et révoquer
  (`DELETE /api/v1/devices/tokens/{id}`) des jetons d'inscription, et rien d'autre. Donnée à un compte de service,
  elle remplace `devices.write`, qui permet aussi de supprimer des ordinateurs : un script ou un agent IA qui
  inscrit des serveurs n'a plus besoin de plus. `devices.write` l'inclut : les rôles et comptes de service
  existants gardent les mêmes droits. La liste des jetons reste en `devices.read`.

## Documentation

- [serveurs-linux.md](serveurs-linux.md#inscription-par-un-script-ou-un-agent-ia) : procédure complète
  d'inscription par un script (compte de service, jeton d'accès, jeton d'inscription, jonction).
- [sso.md](sso.md#comptes-de-service) : le Client ID d'un compte de service est son nom précédé de `svc-` ;
  `invalid_client` au point de jeton signale un Client ID ou un secret faux.

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```

Pour un compte de service existant qui n'inscrit que des serveurs : **SSO & applications → Comptes de service**,
remplacer ses portées `devices.read devices.write` par `devices.enroll`, puis demander les jetons d'accès avec
`scope=devices.enroll`.
