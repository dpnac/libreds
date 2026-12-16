# LibreDS 0.3.1 — notes de version

Correction des commandes d'inscription quand `http.public_url` n'est pas renseigné.

## Corrections

- Sans `http.public_url`, le script Windows téléchargeait l'installateur depuis une adresse relative
  (`/api/v1/agent/windows.msi`), refusée par PowerShell. Les commandes Linux et Windows utilisent
  désormais l'adresse par laquelle la console est ouverte (`https://nom-de-la-console`).
- Le script Windows fonctionne aussi dans PowerShell 7 (`pwsh`) : le certificat de la console n'y était
  pas accepté pour le téléchargement (seule l'empreinte de l'installateur fait foi).
- Pour la même raison, une console nommée dans le domaine AD n'ajoutait pas `--dns` aux commandes ni la
  règle NRPT au script Windows : c'est corrigé.

Avec un mandataire inverse devant la console, renseigner `http.public_url` dans `/etc/libreds/libreds.yaml`
reste la façon sûre de donner l'adresse vue par les ordinateurs.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Seule la console change. Après la mise à jour, créer un nouveau jeton : les commandes affichées pour un
jeton existant ne sont pas recalculées.
