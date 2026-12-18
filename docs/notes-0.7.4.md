# LibreDS 0.7.4 — notes de version

## Comptes de service sans connexion au SSO

Les comptes techniques (sauvegarde, liaison LDAP, imprimantes…) n'ont personne pour configurer une
application d'authentification. Dans **SSO → Authentification unique**, le nouveau réglage **OU des comptes
de service** désigne une ou plusieurs OU, par exemple `OU=Systeme` (sous-OU comprises) :

- leurs comptes ne se connectent jamais au SSO, ni par mot de passe ni par Kerberos (« Ce compte de service
  ne peut pas se connecter au SSO », affiché seulement avec le bon mot de passe) ; ils ne sont donc jamais
  invités à configurer la double authentification, même si elle est obligatoire ;
- ils gardent l'annuaire (LDAP, Kerberos) et les mots de passe d'application ;
- leurs sessions SSO et les jetons des applications sont fermés quand l'OU est ajoutée, ou quand LibreDS
  déplace un compte dans l'OU ;
- `CN=Users` et `CN=Computers` ne peuvent pas être choisis.

Ranger un compte dans une de ces OU lui retire l'accès au SSO sans rien lui donner : la double
authentification ne peut pas être contournée ainsi. Détails dans [sso.md](sso.md#comptes-de-service).

## Mise à jour

Sur le contrôleur principal, puis sur le réplica :

```sh
sudo apt update && sudo apt upgrade
```

Migration `0029` (réglage `service_ous` du SSO, vide par défaut : rien ne change tant qu'aucune OU n'est
choisie).
