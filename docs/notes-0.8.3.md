# LibreDS 0.8.3 — notes de version

## Connexion à l'authentification unique par carte à puce

La carte à puce, la clé PIV ou le token USB qui ouvre la session Windows ou Linux ouvre aussi une session de
l'authentification unique (applications OpenID Connect, Mon espace). Détails dans
[cartes-a-puce.md](cartes-a-puce.md#connexion-à-lauthentification-unique-083).

- **Bouton « Se connecter avec une carte à puce »** sur la page de connexion, dès que les cartes à puce sont
  activées : le navigateur propose le certificat de la carte, le système demande le code PIN.
- **Pas de mot de passe ni de code** : la carte vaut double authentification (`amr` `sc`, `hwk`, `pin`, `mfa`),
  même quand le SSO l'exige ; aucune application d'authentification n'est demandée à configurer.
- **Second port HTTPS 8444** (`http.certificate_listen` : vide = 8444 sur l'adresse de `listen`, `off` =
  aucun) : seul ce port demande un certificat client, la console et les applications jamais. Il est ouvert
  seulement quand la console sert elle-même le HTTPS (TLS automatique ou certificat configuré).
- **Vérification** : certificat actuel d'une carte active de l'autorité des cartes, avec l'UPN du compte ;
  une carte suspendue, révoquée ou remplacée est refusée aussitôt. Compte actif, pas de compte de service, mot
  de passe temporaire ou expiré à changer d'abord. Refus limités par adresse, connexions dans l'audit
  (`sso.sign_in`).
- **Réplicas** : leur console reçoit la carte et transmet le certificat au primaire (en-tête lu seulement
  depuis l'adresse d'un réplica).
- **API** : `GET /api/v1/sign-in/certificate` (navigation, réponse 303 vers la page de connexion),
  `certificate_port` dans `GET /api/v1/sign-in`.

À faire à la mise à jour : ouvrir le port **TCP 8444** dans le pare-feu du primaire et des réplicas (et le
rediriger pour un point d'entrée public du SSO). Sous Linux, le navigateur doit charger le module PKCS#11 de la
carte (OpenSC ou le pilote du fabricant) : voir la documentation. Sans mandataire inverse ni pare-feu à ouvrir,
rien d'autre à faire ; `certificate_listen: off` retire le bouton.

Aucune migration de base de données.
