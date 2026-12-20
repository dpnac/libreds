# LibreDS 0.11.2 — notes de version

**Mot de passe SSH** : la page Ordinateurs indique, pour chaque serveur Linux, si son serveur SSH accepte
les mots de passe. Sans migration.

## Ordinateurs

- Sous le système de chaque serveur : « Mot de passe SSH : autorisé » ou « refusé ».
- L'agent lit la configuration effective de sshd (`sshd -T`) à chaque synchronisation :
  `PasswordAuthentication`, ou `KbdInteractiveAuthentication` avec `UsePAM` (mot de passe demandé par PAM).
  Les blocs `Match` ne sont pas évalués.
- Rien n'est affiché pour un ordinateur Windows, un serveur sans OpenSSH ou un agent plus ancien.
- LibreDS ne modifie pas ce réglage. Les images cloud de Debian (cloud-init) refusent les mots de passe :
  connexion par certificat ou par clé, ou réglage à changer sur le serveur
  ([docs/serveurs-linux.md](serveurs-linux.md#mot-de-passe-ssh)).
- API : `facts.ssh_password` (`allowed` | `refused`) dans `GET /devices`.

## E-mail à l'enrôlement

La documentation explique le cas où aucun e-mail ne part et l'audit ne contient pas de `device.notify`
(jeton sans adresse, ordinateur pas encore à jour) :
[docs/serveurs-linux.md](serveurs-linux.md#être-prévenu-quand-lordinateur-est-prêt).

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```

Sur les serveurs Linux :

```bash
sudo apt update && sudo apt install libreds-agent
```
