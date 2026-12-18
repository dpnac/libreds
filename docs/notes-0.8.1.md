# LibreDS 0.8.1 — notes de version

## Tokens d'entreprise sans application PIV

`libreds-cli smartcard enroll` enrôle aussi les **tokens** (clés cryptographiques USB de type SafeNet eToken,
Thales IDPrime, Feitian ePass…) qui n'ont pas d'application PIV, par le pilote de leur fabricant. Détails dans
[cartes-a-puce.md](cartes-a-puce.md#tokens-sans-application-piv-081).

- Détection automatique : une carte sans application PIV passe par son pilote ; `--token` force ce mode.
- **Windows** : pilote de carte installé (fournisseur de stockage de clés des cartes à puce), sans rien ajouter.
- **Linux, macOS** : PKCS#11 par p11-kit, sinon OpenSC ; `--module` donne la bibliothèque du fabricant.
- La paire de clés (RSA 2048) est générée sur le token ; le code PIN reste celui du token, demandé sur le
  poste. Un PIN trop facile à deviner doit être changé (par `libreds-cli` sous Linux ; avec Ctrl+Alt+Suppr ou
  l'outil du fabricant sous Windows).
- LibreDS ne touche pas au code d'administration du token et n'en conserve aucun secret ; le déblocage du PIN
  se fait avec l'outil du fabricant.
- Le renouvellement reconnaît le token par son numéro ou par le certificat LibreDS qu'il porte.
- `libreds-cli smartcard status` décrit aussi les tokens.
- Console : type de carte (PIV ou token) dans la liste des cartes et la fiche de l'utilisateur.

Rien ne change pour l'ouverture de session : contrôleurs, NTAuth, SSSD et liste de révocation fonctionnent
avec ces tokens comme avec les clés PIV.

Limites :

- la partie Windows n'a pas encore été essayée avec un vrai token (vérifiée à la compilation seulement) ;
  la partie PKCS#11 est testée avec SoftHSM ;
- les lecteurs à clavier (PIN saisi sur le lecteur) ne sont pas pris en charge ;
- sous Linux, `libreds-cli` est désormais lié dynamiquement à la bibliothèque C du système (chargement des
  modules PKCS#11) : il fonctionne sur les distributions à glibc (Debian, Ubuntu, RHEL…), pas sur Alpine.

## Mise à jour

Sur le contrôleur principal, puis sur le réplica :

```sh
sudo apt update && sudo apt upgrade
```

Migration `0035` (type des cartes ; les cartes existantes sont des cartes PIV). Mettre à jour `libreds-cli`
sur les postes d'enrôlement (`sudo apt upgrade`, ou le `libreds-cli.exe` de Mon espace sous Windows) ; pour
les tokens sous Linux : `sudo apt install pcscd opensc-pkcs11`.
