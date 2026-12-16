# LibreDS 0.2.1 — notes de version

Les règles sudo de la console s'appliquent aussi aux contrôleurs de domaine : plus de fichier sudoers à
écrire à la main pour que les administrateurs du domaine utilisent `sudo` sur un contrôleur.

## Nouveautés

**sudo sur les contrôleurs de domaine** (guide [serveurs-linux.md](serveurs-linux.md#contrôleurs-de-domaine))
- Le compagnon `libreds-dc` applique chaque minute les règles sudo qui visent « Tous les serveurs » :
  `/etc/sudoers.d/libreds-dc`, vérifié par `visudo` avant d'être mis en place, retiré quand aucune règle
  ne s'applique. La case « Sans mot de passe » donne `NOPASSWD`.
- Les groupes y sont désignés comme winbind les nomme sur un contrôleur (`%ENTREPRISE\\domain\ admins`) ;
  les comptes y gardent le préfixe du domaine (`ENTREPRISE\p.martin`), les noms courts ne concernent que
  les serveurs joints par `libreds-agent`.
- Une erreur (sudo absent, règle refusée par `visudo`) apparaît dans la santé du contrôleur.
- Le paquet `libreds-dc` dépend désormais de `sudo`.

**API**
- `POST /dc/policy` (compagnon) : nom NetBIOS et règles sudo des contrôleurs.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Mettre à jour la console **et** les contrôleurs (`libreds-dc`). Sans autre changement, la règle installée
par défaut (« Administrateurs du domaine », avec mot de passe) donne sudo aux membres de Domain Admins sur
les contrôleurs, avec leur mot de passe du domaine ; cocher « Sans mot de passe » sur cette règle pour
`NOPASSWD`. Un fichier sudoers ajouté à la main pour le même usage peut être retiré.

Aucune migration. Un compagnon 0.2.1 face à une console 0.2.0 n'applique rien.

## Vérifié

- Contre le contrôleur Samba AD de test, avec winbind : fichier généré accepté par `visudo` ; un membre
  de Domain Admins (règle sans mot de passe) obtient `root` par `sudo -n`, un membre d'un autre groupe
  (règle avec mot de passe) doit saisir son mot de passe ; fichier retiré, plus de droit.
- À dérouler sur un vrai contrôleur Debian 13 : `sudo -l -U 'DOMAINE\identifiant'`, puis `sudo` en
  session SSH d'un membre de Domain Admins, avant et après la case « Sans mot de passe ».
