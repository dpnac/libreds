# LibreDS 0.8.2 — notes de version

## Serveurs Linux derrière un VPN

Correctif de `libreds-agent` (Linux). Un serveur qui ne joint ses contrôleurs que par un VPN pouvait ne plus
démarrer SSSD, puis ne plus pouvoir remonter son VPN, après une coupure. Détails dans
[serveurs-linux.md](serveurs-linux.md#serveur-derrière-un-vpn).

- **Nom de l'ordinateur dans `/etc/hosts`** : l'agent s'assure qu'une ligne donne le nom complet de
  l'ordinateur ; sinon il remplace la ligne `127.0.1.1` par la sienne (`# libreds-agent`), à la jonction et à
  chaque synchronisation. Une machine clonée depuis un modèle gardait le nom du modèle : en démarrant, SSSD
  cherchait alors son propre nom dans le DNS, attendait des contrôleurs injoignables et s'arrêtait
  (`Failed to start sssd.service`). Plus aucun compte du domaine ne pouvait se connecter.
- **Serveur DNS de secours** : sans systemd-resolved, `/etc/resolv.conf` garde le premier serveur DNS
  d'origine après les contrôleurs (au plus deux), avec `options timeout:1 attempts:2`. VPN coupé, le
  serveur VPN reste résolu et le tunnel peut remonter ; tant qu'un contrôleur répond, rien ne change.

Mise à jour : `sudo apt install --only-upgrade libreds-agent`, rien d'autre. Les fichiers sont corrigés à la
synchronisation suivante, même sur un serveur déjà joint (le serveur de secours vient de
`/etc/resolv.conf.libreds-orig`).

Un serveur déjà bloqué (SSSD arrêté, VPN coupé) ne reçoit pas la mise à jour : le réparer d'abord à la main,
comme indiqué dans [serveurs-linux.md](serveurs-linux.md#serveur-derrière-un-vpn).

Test : SSSD réel lancé avec les fichiers de l'agent et des contrôleurs muets (`LIBREDS_TEST_SSSD=1`) ; avec
ceux de la 0.8.1 sur une machine clonée, il échoue comme sur le terrain, avec ceux de la 0.8.2 il démarre.

Rien ne change pour la console, les contrôleurs ni les ordinateurs Windows.
