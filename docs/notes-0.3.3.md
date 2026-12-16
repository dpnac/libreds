# LibreDS 0.3.3 — notes de version

Agent Windows validé sur un vrai poste ; journal plus clair pendant la jonction ; console d'un réplica
reconnue par les navigateurs.

## Corrections

- Entre la jonction et le redémarrage d'un ordinateur Windows, l'agent écrivait chaque minute
  « politique non appliquée » au niveau ERROR. L'attente du redémarrage est normale : elle est
  désormais signalée une fois, au niveau INFO (« règles appliquées après le redémarrage de
  l'ordinateur »). La console affiche toujours « À redémarrer ».

- La console installée sur un contrôleur réplica présentait un certificat de sa propre autorité
  interne, inconnue des postes : le navigateur affichait « Non sécurisé ». Seule l'autorité du
  contrôleur principal est en effet installée sur les ordinateurs. Désormais le compagnon `libreds-dc`
  annonce les noms de la console de son hôte, le contrôleur principal lui émet un certificat signé par
  son autorité, et le compagnon l'installe (`/var/lib/libreds/tls/primary.crt` et `primary.key`). La console
  le présente aux navigateurs dans la minute, sans redémarrage. Les noms retenus sont ceux du
  contrôleur : nom d'hôte, noms sous le domaine AD ou le domaine de messagerie, ses adresses ; jamais
  ceux d'un autre contrôleur. Le certificat est réémis tous les 30 jours et quand les noms changent.
  Les clients qui épinglent l'autorité propre de la console (compagnon, agents inscrits sur cette
  console) gardent son certificat habituel.

## Vérifié

- Jonction d'un poste Windows 11 Professionnel 25H2 avec le script de la console : inscription,
  règle NRPT, horloge recalée sur les contrôleurs, jonction, redémarrage, puis état « À jour » ;
  autorité interne de LibreDS reconnue sur le poste Windows et sur un serveur Linux.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur chaque contrôleur, mettre à jour `libreds-dc` (le compagnon) en même temps que `libreds` : le
certificat de la console d'un réplica arrive quelques minutes après la mise à jour des deux contrôleurs.
Vérification depuis un poste inscrit : la console du réplica s'ouvre sans avertissement, par son nom
d'hôte ou son nom sous le domaine AD.

Sur les serveurs Linux, mettre à jour `libreds-agent`. Les postes Windows déjà inscrits se mettent à
jour en réinstallant le MSI (le script d'inscription n'est pas à relancer) :

```powershell
curl.exe -k -f -sS -o "$env:TEMP\libreds-agent.msi" https://CONSOLE/api/v1/agent/windows.msi
msiexec /i "$env:TEMP\libreds-agent.msi" /qn
```

Vérifier l'empreinte du fichier (`Get-FileHash`) avec la valeur `X-Checksum-Sha256` donnée par la console
ou le fichier `SHA256SUMS` de la release avant de l'installer.
