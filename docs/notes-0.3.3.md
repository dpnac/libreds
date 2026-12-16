# LibreDS 0.3.3 — notes de version

Agent Windows validé sur un vrai poste ; journal plus clair pendant la jonction.

## Corrections

- Entre la jonction et le redémarrage d'un ordinateur Windows, l'agent écrivait chaque minute
  « politique non appliquée » au niveau ERROR. L'attente du redémarrage est normale : elle est
  désormais signalée une fois, au niveau INFO (« règles appliquées après le redémarrage de
  l'ordinateur »). La console affiche toujours « À redémarrer ».

## Vérifié

- Jonction d'un poste Windows 11 Professionnel 25H2 avec le script de la console : inscription,
  règle NRPT, horloge recalée sur les contrôleurs, jonction, redémarrage, puis état « À jour » ;
  autorité interne de LibreDS reconnue sur le poste Windows et sur un serveur Linux.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur les serveurs Linux, mettre à jour `libreds-agent`. Les postes Windows déjà inscrits se mettent à
jour en réinstallant le MSI (le script d'inscription n'est pas à relancer) :

```powershell
curl.exe -k -f -sS -o "$env:TEMP\libreds-agent.msi" https://CONSOLE/api/v1/agent/windows.msi
msiexec /i "$env:TEMP\libreds-agent.msi" /qn
```

Vérifier l'empreinte du fichier (`Get-FileHash`) avec la valeur `X-Checksum-Sha256` donnée par la console
ou le fichier `SHA256SUMS` de la release avant de l'installer.
