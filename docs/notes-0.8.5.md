# LibreDS 0.8.5 — notes de version

## Code PIN oublié ou bloqué : déblocage en libre-service

Une carte PIV (YubiKey, Nitrokey, Token2…) dont le code PIN est oublié ou bloqué se débloque sans
réenrôlement : le certificat ne change pas. Détails dans
[cartes-a-puce.md](cartes-a-puce.md#code-pin-oublié-ou-bloqué-085).

- **Mon espace** → **Cartes à puce** → **Code PIN oublié ou bloqué** : après la double authentification, un code
  de déblocage à usage unique (15 minutes).
- **Administrateur** : **Débloquer le PIN** sur la fiche de l'utilisateur ou dans la liste des cartes
  (`smartcards.write`, `admins.write` pour un compte privilégié), par exemple pour un utilisateur sans double
  authentification.
- **Poste** : `libreds-cli smartcard unblock` fait choisir le nouveau code PIN sur place (jamais transmis),
  débloque la carte avec le PUK conservé chiffré par LibreDS (jamais affiché), puis remplace le PUK. Une autre
  carte que celle du code est refusée avant tout essai du PUK ; une confirmation perdue se rattrape au
  déblocage suivant.
- **Réglage** : page **Cartes à puce**, case **Déblocage du code PIN depuis Mon espace** (activée par défaut).
- **Tokens** : LibreDS ne conserve pas leur code d'administration ; ils se débloquent avec l'outil du fabricant.
- **Audit** : `smartcard.unblock_create`, `smartcard.unblock_begin`, `smartcard.unblock` (jamais de PUK).
- **API** : `POST /api/v1/smartcards/{id}/unblock`, `POST /api/v1/account/smartcards/{id}/unblock`,
  `POST /api/v1/smartcards/unblock/begin|finish` (`libreds-cli`), `self_unblock` dans les réglages.
- Migration `0037` (`smartcard_settings.self_unblock`, `smartcards.puk_next`, nature des codes).

Mise à jour : le serveur `libreds` et `libreds-cli` des postes en 0.8.5. Les contrôleurs n'ont rien de nouveau
à appliquer.

Test : parcours complet de `libreds-cli` contre l'API avec une carte PIV simulée (PIN bloqué, confirmation
perdue puis rattrapée, autre carte, PUK bloqué) ; déblocage et changement de PUK à travers un vrai `pcscd`
(lecteur virtuel vsmartcard).
