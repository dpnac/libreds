# LibreDS 0.4.8 — notes de version

Versions des contrôleurs visibles depuis la console, plus de fausse alerte après une mise à jour.

## Nouveautés

- **Version de chaque contrôleur** : le compagnon `libreds-dc` remonte aussi la version du paquet
  `libreds` installé sur sa machine. La page Contrôleurs affiche pour chacun les deux versions et
  les compare à celle de la console : « À jour », « En retard sur la console » (avec la commande à
  lancer sur ce contrôleur) ou « Plus récent que la console » (le contrôleur principal reste à mettre
  à jour). La Vue d'ensemble signale « N contrôleur(s) en retard » sur la carte Version.
- **Dernier rapport d'état** : la page Contrôleurs indique quand l'état de chaque contrôleur a été
  vérifié pour la dernière fois.

## Corrections

- Après une mise à jour, le compagnon pouvait demander la politique sudo pendant que la console
  redémarrait : l'erreur `POST /dc/policy … connection refused` restait affichée jusqu'au rapport
  d'état suivant. Une console injoignable n'est maintenant signalée qu'au bout de 3 minutes, et le
  compagnon renvoie son état dès qu'une erreur signalée disparaît.
- Les versions de test publiées dans le dépôt APT (`0.5.0~rc1`) sont comparées comme des
  pré-versions : une `rc` n'est plus prise pour la version finale.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur le contrôleur principal, puis sur le réplica. Pas de migration. La version d'un contrôleur
apparaît dans la console après son premier rapport d'état en 0.4.8 (2 minutes au plus).
