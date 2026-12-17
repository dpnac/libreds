# LibreDS 0.4.11 — notes de version

Connexion silencieuse (`prompt=none`) aux applications déjà utilisées.

## Corrections

- Une application qui redemande une connexion sans rien afficher à l'utilisateur (`prompt=none`,
  utilisé par certains portails captifs et pare-feu) recevait `consent_required` : LibreDS acceptait
  le consentement sans le faire mémoriser par Hydra. Le consentement est maintenant mémorisé 30 jours.
  Hydra repasse quand même par LibreDS à chaque connexion : l'accès (groupes autorisés, compte actif)
  et les informations envoyées sont vérifiés à chaque fois. « Fermer les sessions » et le départ d'un
  utilisateur effacent aussi ces consentements.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur le contrôleur principal, puis sur le réplica. Pas de migration. Les utilisateurs déjà connectés
font une connexion normale une fois, puis la connexion silencieuse fonctionne.
