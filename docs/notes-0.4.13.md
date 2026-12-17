# LibreDS 0.4.13 — notes de version

Connexion silencieuse (`prompt=none`) pour un utilisateur déjà connecté à LibreDS.

## Corrections

- Une application qui demande une connexion silencieuse (`prompt=none`, utilisé par certains portails
  captifs et pare-feu) recevait `login_required` quand l'utilisateur s'était connecté à Mon espace ou par
  Kerberos sans passer par une application : Hydra ne connaissait pas encore sa session. LibreDS laisse
  maintenant passer la demande jusqu'à sa page de connexion, qui l'accepte aussitôt, sans rien demander.
  Si l'utilisateur n'a pas accès à l'application, celle-ci reçoit `access_denied` au lieu d'une page
  d'erreur. Sans aucune session, l'application reçoit toujours `login_required`.
- Le cookie de session des utilisateurs du SSO passe de `SameSite=Strict` à `SameSite=Lax`, comme celui
  d'Hydra : un navigateur n'envoie pas un cookie `Strict` quand une application le redirige vers le SSO.
  Les requêtes qui modifient quelque chose restent refusées depuis un autre site. La session des
  administrateurs de la console reste `Strict`.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur le contrôleur principal, puis sur le réplica. Pas de migration. Une session ouverte avant la mise
à jour reçoit le nouveau cookie dès que l'utilisateur rouvre Mon espace ou une page de connexion du SSO.
