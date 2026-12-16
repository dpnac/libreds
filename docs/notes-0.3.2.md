# LibreDS 0.3.2 — notes de version

Script d'inscription Windows plus robuste.

## Corrections

- Windows PowerShell (5.1) refusait de télécharger l'installateur depuis une console au certificat
  interne : « La connexion sous-jacente a été fermée : Une erreur inattendue s'est produite lors de
  l'envoi ». Le script télécharge désormais avec `curl.exe` (Windows 10 et plus récents), sinon avec
  PowerShell et une politique de certificat qui fonctionne. L'empreinte SHA-256 de l'installateur reste
  vérifiée dans tous les cas.
- Le script forme un seul bloc : collé dans PowerShell, il s'arrête à la première erreur au lieu
  d'exécuter les lignes suivantes.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Seule la console change. Créer un nouveau jeton pour obtenir le nouveau script.
