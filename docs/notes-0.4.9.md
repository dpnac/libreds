# LibreDS 0.4.9 — notes de version

Connexion au SSO sans mot de passe depuis un ordinateur du domaine (Kerberos), et applications qui
envoient leur secret dans le corps de la requête.

## Nouveautés

- **Connexion Kerberos** : sur un ordinateur joint au domaine, l'utilisateur déjà connecté à sa
  session Windows ou Linux se connecte au SSO sans ressaisir son mot de passe (bouton « Utiliser la
  session de cet ordinateur », puis automatiquement aux connexions suivantes). La double
  authentification reste demandée selon la politique du SSO : le ticket Kerberos remplace le mot de
  passe, pas le second facteur. Page **Applications (SSO)**, carte « Connexion Kerberos » :
  LibreDS crée dans l'annuaire le compte d'ordinateur `LIBREDS-SSO$` (nom de service
  `HTTP/<nom du SSO>`, AES uniquement, mot de passe aléatoire chiffré dans la base), renouvelle sa
  clé à la demande (l'ancienne reste acceptée 12 h) et le supprime. Voir [sso.md](sso.md#connexion-kerberos).
- **Navigateurs configurés par `libreds-agent`** : quand la connexion Kerberos est active, l'agent
  ajoute le nom du SSO à la liste `AuthServerAllowlist` d'Edge et de Chrome (Windows et Linux),
  de Chromium, et à `network.negotiate-auth.trusted-uris` de Firefox sous Linux. Les noms déjà
  présents sont gardés ; l'agent ne retire que ceux qu'il a ajoutés.
- **Envoi du secret au point de jeton** (fiche d'une application web ou d'un compte de service) :
  *En-tête HTTP Basic* (par défaut) ou *Corps de la requête* (`client_secret_post`), pour les
  équipements qui ne connaissent que cette méthode (pare-feu prévus pour Microsoft Entra ID par
  exemple).
- **Refus du SSO dans le journal** : une demande refusée par Hydra (secret client faux, mauvaise
  méthode d'envoi du secret, flux non autorisé…) apparaît maintenant dans `journalctl -u libreds`
  (« SSO request refused », avec la raison et le chemin, jamais le secret).

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur le contrôleur principal, puis sur le réplica, puis les agents (`libreds-agent`) des ordinateurs.
Migrations `0020` (connexion Kerberos) et `0021` (méthode d'envoi du secret, `client_secret_basic`
pour les applications existantes) : rien ne change tant que vous n'activez pas ces options.
