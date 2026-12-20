# LibreDS 0.11.1 — notes de version

**Durée des sessions de la console** : réglable dans **Paramètres**, avec un avertissement 15 minutes
avant la déconnexion pour prolonger la session. Migration `0044`.

## Paramètres → Sessions de la console

- **Durée maximale d'une session** (1 h à 24 h) et **déconnexion après inactivité** (5 min à 8 h, pas plus
  que la durée maximale), modifiables avec la permission `settings.write`.
- « Fichier de configuration » reprend les valeurs de `/etc/libreds/libreds.yaml` (`auth.session_ttl`,
  `auth.idle_timeout`, 8 h et 30 min par défaut) : c'est le réglage après la mise à jour, rien ne change tant
  qu'on n'en choisit pas d'autre.
- Une nouvelle durée maximale vaut pour les sessions ouvertes ou prolongées ensuite ; l'inactivité
  s'applique tout de suite à toutes les sessions.
- Audit `settings.sessions` (avant / après).

## Avertissement avant la déconnexion

- 15 minutes avant la fin de la session, une fenêtre affiche le temps restant, et le **titre de l'onglet**
  alterne avec le compte à rebours (« ⏳ 12:34 · Session bientôt fermée ») pour se voir depuis un autre onglet.
- **Inactivité** : « Rester connecté » suffit (avertissement à la moitié du délai s'il fait moins de 30 min).
- **Durée maximale** : l'administrateur saisit un code de son application d'authentification (ou un code de
  secours ; son mot de passe s'il n'a pas de TOTP) et la session repart pour une durée complète. « Plus tard »
  masque la fenêtre jusqu'aux 2 dernières minutes ; le titre continue de décompter.
- Les codes faux comptent avec ceux de la connexion : au 5ᵉ, la session est fermée (`too_many_codes`), et le
  verrouillage progressif du compte s'applique. Audit `auth.session_extend` (méthode : `totp`, `recovery_code`,
  `password`), échecs compris.
- Les onglets de la console partagent l'activité et la prolongation : un onglet actif garde les autres
  ouverts, et une session prolongée dans un onglet l'est dans tous.

## API

- `POST /auth/session/extend` : sans `proof`, compte comme une activité ; avec `proof` (code TOTP, code de
  secours, ou mot de passe pour un compte sans TOTP), repousse la fin de la session à maintenant + durée
  maximale (jamais plus tôt qu'avant). Erreurs `422 invalid_code` / `invalid_password`, `401 too_many_codes`.
- `GET /auth/session` renvoie `session_ttl_seconds`.
- `GET /settings` renvoie `session_ttl_default` et `idle_timeout_default` ; `PUT /settings` accepte
  `session_ttl_minutes` et `idle_timeout_minutes` (`null` : valeur du fichier ; absent : inchangé).

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```

Les contrôleurs et les agents ne changent pas.
