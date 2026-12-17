# LibreDS 0.4.6 — notes de version

Groupes envoyés par application et aperçu du jeton.

## Nouveautés

- **Groupes envoyés** (fiche d'une application SSO) : la revendication `groups` peut être envoyée
  même quand l'application ne demande pas la portée `groups`. Utile pour les applications qui ne
  demandent que `openid profile email` mais savent lire les groupes, comme le fournisseur
  « OIDC (Generic) » de NetBird (synchronisation des groupes par le jeton). Trois choix :
  - si l'application demande la portée « groups » (comportement précédent, par défaut) ;
  - toujours, avec tous les groupes de l'utilisateur ;
  - toujours, avec seulement les groupes autorisés de l'application : les autres groupes de
    l'annuaire ne sont jamais transmis.
- **Aperçu du jeton** (fiche d'une application SSO) : pour un utilisateur et des portées, la console
  affiche les informations que l'application recevrait (émetteur, `sub`, nom, adresse e-mail, groupes…)
  et si l'utilisateur peut s'y connecter. Aucun jeton n'est émis.
- API : propriété `groups_claim` des applications (`requested`, `always`, `allowed`) et
  `GET /api/v1/sso/clients/{id}/token-preview?user=…&scope=…` (permission `sso.read`).

## Documentation

- `docs/sso.md` : groupes envoyés, aperçu du jeton, dépannage de `invalid_client` (vérifier un secret
  sans l'afficher) ; l'exemple de configuration montre l'émetteur sans barre oblique finale.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur le contrôleur principal (et le réplica pour la console). Migration `0018` : les applications
existantes gardent le comportement précédent (groupes envoyés si la portée est demandée).

### NetBird

1. Dans LibreDS, fiche de l'application NetBird : **Groupes envoyés** → *Toujours (seulement les
   groupes autorisés)*, puis **Enregistrer**. Vérifiez avec l'**aperçu du jeton**.
2. Dans NetBird, **Settings › Groups** : activez **Enable JWT group sync**, **JWT claim** `groups`.
   Laissez **JWT allow groups** vide jusqu'à avoir vérifié qu'un utilisateur reçoit bien ses groupes.
3. Déconnectez-vous de NetBird puis reconnectez-vous : les groupes apparaissent dans
   **Access Control › Groups**.
