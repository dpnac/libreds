# LibreDS 0.4.12 — notes de version

Personnalisation des pages de connexion, de Mon espace et de la console.

## Nouveautés

- Page **Personnalisation** (Administration) : nom affiché, logo, couleur principale, fond (couleur ou
  image), message d'accueil, texte d'aide, pied de page et liens (support, mentions légales…), avec un
  aperçu en direct. Appliquée à la connexion au SSO, au consentement, à la déconnexion, à Mon espace, à
  la page de connexion de la console et à sa barre latérale. Voir [SSO — Personnalisation](sso.md#personnalisation).
- Contrôles : logo et fond limités en taille, SVG sans script ni ressource externe, couleur principale
  assez contrastée pour rester lisible (4,5:1), liens `https://` ou `mailto:` uniquement.
- API : `GET /api/v1/branding` (public), `PUT /api/v1/branding` (`settings.write`, audit
  `branding.update`), `GET /api/v1/branding/logo` et `/branding/background`.

## Corrections

- Vue d'ensemble : la carte « Ory Hydra » affichait « Non configuré — phase 3 » alors que le SSO
  fonctionnait. Elle indique maintenant l'état réel (opérationnel, arrêté, désactivé, non installé),
  l'émetteur et le nombre d'applications, et mène à la page SSO.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur le contrôleur principal, puis sur le réplica. Migration `0023` (table `branding`), appliquée
automatiquement après une sauvegarde.
