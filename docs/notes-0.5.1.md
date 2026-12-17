# LibreDS 0.5.1 — notes de version

## Corrections

- Serveurs Linux : la mise à jour du paquet `libreds-agent` ne redémarrait pas l'agent. Le service
  continuait d'exécuter la version installée lors de la jonction ; la page Ordinateurs affichait donc une
  ancienne version d'agent, et les serveurs n'étaient pas gérés par LAPS. Le paquet redémarre maintenant
  l'agent après chaque mise à jour (Debian et famille Red Hat).
- Page Administrateurs locaux (LAPS) : un ordinateur dont le premier mot de passe n'est pas encore arrivé
  affichait « Géré » sans compte ni date ; il affiche maintenant « En attente de l'agent ». La page se
  rafraîchit toutes les 5 secondes tant qu'un agent a un changement à transmettre.

## Mise à jour

Sur chaque serveur Linux, cette fois encore, redémarrer l'agent après la mise à jour (le paquet en place
n'a pas le script de redémarrage) :

```sh
sudo apt update && sudo apt install --only-upgrade libreds-agent
sudo systemctl restart libreds-agent
```

Les mises à jour suivantes redémarrent l'agent sans intervention. Console, contrôleurs et ordinateurs
Windows : rien de particulier, pas de migration.
