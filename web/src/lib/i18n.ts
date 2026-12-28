// French interface strings. Keys are stable so that other languages can be
// added as parallel dictionaries.
import { ApiError } from './api';

const errors: Record<string, string> = {
	network: 'Le serveur LibreDS est injoignable.',
	internal: 'Erreur interne du serveur.',
	unauthorized: 'Votre session a expiré. Reconnectez-vous.',
	forbidden: 'Vous n’avez pas les droits nécessaires.',
	stage_required: 'Terminez d’abord la connexion.',
	invalid_credentials: 'Identifiant ou mot de passe incorrect.',
	invalid_code: 'Code incorrect ou expiré.',
	invalid_password: 'Mot de passe incorrect.',
	reauth_required: 'Cette application demande de saisir à nouveau votre mot de passe.',
	service_account: 'Ce compte de service ne peut pas se connecter au SSO.',
	too_many_codes: 'Trop de codes incorrects : reconnectez-vous avec votre mot de passe.',
	console_mfa: 'Votre double authentification est celle de votre compte d’administrateur : gérez-la depuis la console.',
	rate_limited: 'Trop de tentatives. Réessayez dans une minute.',
	login_throttled:
		'Trop de mots de passe incorrects pour ce compte depuis cette adresse : patientez quelques secondes avant de réessayer (15 minutes si l’adresse est bloquée).',
	invalid_setup_token: 'Jeton d’initialisation incorrect.',
	setup_done: 'L’instance est déjà initialisée.',
	password_policy: 'Le mot de passe ne respecte pas la politique.',
	validation_failed: 'Certains champs sont invalides.',
	username_taken: 'Cet identifiant est déjà utilisé.',
	totp_enabled: 'Une application d’authentification est déjà configurée.',
	totp_not_started: 'Recommencez la configuration de l’application.',
	totp_not_enabled: 'Configurez d’abord une application d’authentification.',
	privilege_escalation: 'Ce compte ou ce rôle dispose de droits que vous n’avez pas.',
	last_global_admin: 'Au moins un administrateur global actif doit rester.',
	self_disable: 'Vous ne pouvez pas désactiver votre propre compte.',
	self_reset: 'Utilisez « Mon espace » pour votre propre compte.',
	not_found: 'Élément introuvable.',
	cross_origin: 'Requête refusée (origine différente).',
	invalid_json: 'Requête invalide.',
	invalid_state: 'Action impossible dans l’état actuel du contrôleur.',
	primary_not_ready: 'Installez d’abord le contrôleur principal.',
	directory_not_ready: 'Le domaine n’est pas encore installé.',
	already_shown: 'Ce mot de passe a déjà été affiché.',
	already_installed: 'Un domaine est déjà installé.',
	hostname_mismatch: 'Ce jeton est destiné à un autre contrôleur.',
	invalid_token: 'Jeton invalide ou expiré.',
	exists: 'Un objet portant ce nom existe déjà à cet emplacement.',
	not_empty: 'Cette unité d’organisation n’est pas vide.',
	protected: 'Objet intégré à l’annuaire : action impossible.',
	directory_unavailable: 'Aucun contrôleur de domaine ne répond.',
	primary_unreachable: 'Le serveur principal est injoignable.',
	primary_error: 'Le serveur principal n’a pas pu enregistrer ce contrôleur.',
	fingerprint_mismatch: 'Le serveur principal présente un autre certificat que celui confirmé : vérifiez de nouveau l’empreinte.',
	endpoint_exists: 'Ce point d’entrée existe déjà.',
	acme_not_configured: 'Renseignez d’abord le compte ACME et au moins un fournisseur DNS.',
	no_internal_ca: 'La console n’a pas d’autorité interne (TLS automatique désactivé) : choisissez Let’s Encrypt ou un certificat auto-signé.',
	no_zone: 'Aucune zone de vos fournisseurs DNS ne contient ce nom.',
	dns_provider_error: 'L’API du fournisseur DNS a refusé la requête.',
	name_taken: 'Ce nom est déjà utilisé.',
	login_taken: 'Un autre compte ou groupe utilise maintenant cet identifiant : renommez-le ou supprimez-le, puis restaurez.',
	parent_missing: 'L’unité d’organisation d’origine n’existe plus : choisissez-en une autre.',
	too_many: 'Cet utilisateur a déjà 25 mots de passe d’application : révoquez-en un.',
	key_exists: 'Cette clé est déjà enregistrée pour ce compte.',
	too_many_keys: 'Ce compte a déjà 20 clés SSH : retirez-en une.',
	not_eligible: 'Ce compte ne peut pas (ou plus) demander cette élévation : il n’est membre d’aucun groupe de la règle, ou la règle est désactivée.',
	unsupported_login: 'L’identifiant de ce compte contient des caractères que sudo et Windows n’acceptent pas ici (lettres, chiffres et . _ - seulement).',
	shared_mailbox: 'C’est une boîte partagée : personne ne s’y connecte (pas de mot de passe, compte toujours désactivé). Gérez-la depuis la page Boîtes partagées.',
	shared_mailbox_ou: 'L’OU « Boîtes partagées » est réservée aux boîtes partagées : créez-les depuis la page Boîtes partagées.',
	mail_sync_not_allowed: 'Ce client d’authentification n’a pas l’usage « Messagerie (IMAP) » : il ne peut pas lire les boîtes partagées.',
	elevation_open: 'Une demande pour cette règle est déjà en attente ou en cours.',
	elevation_state: 'Cette demande a déjà été traitée ou a pris fin : rechargez la page.',
	self_approval: 'Vous ne pouvez pas traiter votre propre demande : un autre approbateur doit le faire.',
	device_exists: 'Un serveur de ce nom est déjà inscrit.',
	computer_exists: 'L’annuaire a déjà un compte d’ordinateur de ce nom.',
	laps_disabled: 'Le mot de passe administrateur de ce type d’ordinateur n’est pas géré : activez-le dans les réglages.',
	laps_unsupported: 'L’agent de cet ordinateur est trop ancien : mettez-le à jour (0.5.0 ou plus récent).',
	laps_not_set: 'L’agent n’a pas encore transmis de mot de passe pour cet ordinateur.',
	sso_disabled: 'L’authentification unique (SSO) n’est pas activée.',
	ssh_disabled: 'L’autorité de certification SSH n’est pas activée.',
	radius_client_exists: 'Un client RADIUS porte déjà ce nom ou cette adresse.',
	radius_client_in_use: 'Une politique RADIUS nomme ce client : retirez-le d’abord de la politique.',
	tacacs_device_exists: 'Un équipement TACACS+ porte déjà ce nom ou cette adresse.',
	tacacs_device_in_use: 'Une règle TACACS+ nomme cet équipement : retirez-le d’abord de la règle.',
	ssh_login_refused: 'Ce compte ne peut pas recevoir de certificat SSH.',
	ssh_code_unknown: 'Ce code est inconnu, expiré ou déjà utilisé : relancez « libreds-cli ssh login ».',
	kerberos_disabled: 'La connexion Kerberos n’est pas activée.',
	certificate_missing:
		'Aucun certificat n’a été présenté : branchez votre carte ou votre clé, choisissez son certificat quand le navigateur le propose, puis réessayez.',
	certificate_failed: 'Ce certificat ne permet pas de se connecter (carte suspendue, révoquée, remplacée ou d’une autre autorité).',
	certificate_disabled: 'La connexion par carte à puce n’est pas activée.',
	certificate_password: 'Le mot de passe de ce compte doit d’abord être changé : connectez-vous avec votre identifiant et votre mot de passe.',
	invalid_return: 'Adresse de retour refusée.',
	kerberos_failed: 'La session de cet ordinateur n’a pas été reconnue : connectez-vous avec votre identifiant et votre mot de passe.',
	negotiate:
		'Le navigateur n’a pas transmis la session de cet ordinateur (ordinateur hors domaine ou navigateur non configuré) : connectez-vous avec votre identifiant et votre mot de passe.',
	sso_unavailable: 'Le serveur d’authentification unique ne répond pas. Réessayez dans un instant.',
	app_not_allowed: 'Votre compte n’a pas accès à cette application.',
	conditional_access_blocked:
		'Connexion refusée par une règle d’accès conditionnel de votre organisation (réseau, adresse ou appareil). Contactez votre administrateur si besoin.',
	certificate_required: 'Votre organisation exige ici une connexion par carte à puce : branchez votre carte ou votre clé et utilisez le bouton ci-dessous.',
	step_up_required: 'Cette application demande une vérification supplémentaire.',
	saml_name_id_missing:
		'Votre compte n’a pas l’information que cette application utilise pour vous identifier (adresse e-mail ou UPN). Contactez votre administrateur.',
	managed_group: 'Les membres de ce groupe sont gérés par une règle d’adhésion automatique : modifiez la règle, ou désactivez-la, depuis la page Adhésion automatique.',
	network_in_use: 'Une règle d’accès conditionnel utilise ce réseau : retirez-le d’abord de la règle.',
	sign_in_expired: 'La demande de connexion a expiré : relancez-la depuis l’application.',
	account_disabled: 'Ce compte est désactivé.',
	invalid_current_password: 'Le mot de passe actuel est incorrect.',
	invalid_current_code: 'Code incorrect : saisissez un code de votre application d’authentification ou un code de secours.',
	passkeys_disabled: 'Les passkeys ne sont pas activées.',
	passkey_failed: 'Cette passkey n’a pas été acceptée (inconnue, retirée, ou créée pour une autre adresse).',
	passkey_expired: 'La demande a expiré : recommencez.',
	passkey_exists: 'Cette passkey est déjà enregistrée.',
	too_many_passkeys: 'Ce compte a déjà le nombre maximal de passkeys (10) : retirez-en une d’abord.',
	no_passkey: 'Aucune passkey n’est enregistrée pour ce compte.',
	invalid_tap: 'Identifiant ou passe d’accès incorrect, ou passe déjà utilisé.',
	tap_not_started: 'Ce passe d’accès n’est pas encore valable : réessayez à partir de l’heure indiquée par votre administrateur.',
	tap_refused: 'Ce compte ne peut pas recevoir de passe d’accès (désactivé, expiré, intégré, de service ou boîte partagée).',
	logout_confirmation_required: 'Confirmez la déconnexion.',
	account_not_ready: 'Terminez d’abord la configuration de ce compte sur la console principale (double authentification, mot de passe).',
	smartcards_disabled: 'Les cartes à puce ne sont pas activées.',
	smartcard_state: 'Action impossible dans l’état actuel de la carte.',
	smartcard_account: 'Ce compte ne peut pas recevoir de carte à puce (désactivé, intégré ou sans UPN).',
	smartcard_limit: 'Ce compte a déjà le nombre maximal de cartes.',
	smartcard_self_enroll: 'L’enrôlement depuis Mon espace est désactivé : demandez un code à un administrateur.',
	smartcard_in_use: 'Cette carte est déjà enregistrée.',
	smartcard_self_unblock: 'Le déblocage depuis Mon espace est désactivé : demandez un code à un administrateur.',
	smartcard_token: 'LibreDS ne conserve pas le PUK d’un token ni d’un fichier : un token se débloque avec l’outil de son fabricant.',
	smartcard_files: 'Les fichiers de certificat (.p12) ne sont pas autorisés.',
	smartcard_other_card: 'Ce n’est pas la carte de ce code.',
	smtp_not_configured: 'Renseignez d’abord le serveur et l’expéditeur, puis enregistrez.',
	smtp_unreachable: 'Serveur SMTP injoignable : vérifiez le nom, le port et le pare-feu.',
	smtp_tls: 'Échec du chiffrement : le serveur ne propose pas STARTTLS ou son certificat n’est pas reconnu.',
	smtp_auth: 'Le serveur SMTP a refusé l’utilisateur ou le mot de passe.',
	smtp_rejected: 'Le serveur SMTP a refusé l’expéditeur ou le destinataire.',
	smtp_failed: 'Le serveur SMTP n’a pas accepté le message.',
	backup_not_configured: 'Ajoutez d’abord une clé de chiffrement (clé publique age ou SSH) et enregistrez.',
	backup_busy: 'Une sauvegarde est déjà en cours : attendez qu’elle se termine.',
	backup_no_local_copy: 'Cette archive n’est plus conservée sur le serveur : récupérez-la depuis une destination.',
	mfa_required: 'Configurez d’abord la double authentification (application d’authentification).',
	too_many_webhooks: 'Nombre maximal de webhooks atteint (20) : supprimez-en un d’abord.',
	delivery_pending: 'Cet envoi attend déjà son prochain essai.',
	gelf_not_configured: 'Renseignez d’abord le serveur Graylog, puis enregistrez.',
	site_not_empty: 'Ce site contient encore des contrôleurs ou des sous-réseaux : déplacez-les d’abord.',
	site_unlinked: 'Refusé : un site qui contient des contrôleurs n’aurait plus de lien de site vers les autres, sa réplication s’arrêterait.',
	companion_outdated: 'Mettez d’abord libreds-dc à jour sur ce contrôleur (0.17.0 ou plus récent).',
	job_pending: 'La même action attend déjà le compagnon de ce contrôleur.',
	unknown_partner: 'Ce contrôleur ne réplique pas depuis ce partenaire.',
	holds_roles: 'Ce contrôleur détient déjà les rôles FSMO.',
	interactive_only: 'Cette action doit être confirmée par un administrateur dans la console.',
	no_update: 'Aucune nouvelle version n’est publiée.',
	version_changed: 'Une version plus récente vient d’être publiée : rechargez la page.',
	update_not_failed: 'La dernière mise à jour de cet agent n’a pas échoué.',
	update_in_progress: 'Une mise à jour est déjà en cours : attendez sa fin.',
	updater_missing: 'Le service de mise à jour (libreds-update.path) n’est pas installé sur ce serveur.',
	console_outdated: 'Mettez d’abord la console à jour : le dépôt ne propose que sa dernière version.',
	controller_current: 'Ce contrôleur a déjà la version de la console.',
	local_controller: 'Ce contrôleur est sur le serveur de la console : il est mis à jour avec elle.',
	controller_inactive: 'Ce contrôleur n’est pas actif.',
	not_available: 'Fonction indisponible sur cette console.',
	verification_running: 'Une vérification du journal est déjà en cours.',
	request_closed: 'Cette demande est close.',
	wrong_kind: 'Action impossible pour ce type de demande.',
	already_extended: 'Le délai a déjà été prolongé une fois.',
	not_exported: 'Exportez d’abord les données de la personne.',
	subject_present: 'Le compte existe encore dans l’annuaire : supprimez-le d’abord.',
	console_account: 'Un compte d’administration de la console porte ces identifiants : supprimez-le d’abord.',
	identifier_in_use: 'Un identifiant de la demande appartient à un autre compte de l’annuaire.'
};

export function errorMessage(err: unknown): string {
	if (err instanceof ApiError) return errors[err.code] ?? err.message;
	return errors.internal;
}

export const actionLabels: Record<string, string> = {
	'auth.login': 'Connexion',
	'tasks.acknowledge': 'Acquittement de tâches en échec',
	'auth.logout': 'Déconnexion',
	'auth.mfa.enroll': 'Activation de la double authentification',
	'auth.mfa.recovery_codes': 'Nouveaux codes de secours',
	'auth.password.change': 'Changement de mot de passe',
	'setup.organization': 'Initialisation de l’organisation',
	'setup.first_admin': 'Création du premier administrateur',
	'setup.token': 'Jeton d’initialisation',
	'admin.create': 'Création d’un administrateur',
	'admin.update': 'Modification d’un administrateur',
	'admin.roles': 'Modification des rôles',
	'admin.reset_password': 'Réinitialisation du mot de passe',
	'admin.reset_mfa': 'Réinitialisation de la double authentification',
	'users.create': 'Création d’un utilisateur',
	'users.update': 'Modification d’un utilisateur',
	'users.enable': 'Réactivation d’un utilisateur',
	'users.disable': 'Désactivation d’un utilisateur',
	'users.password': 'Réinitialisation du mot de passe d’un utilisateur',
	'users.unlock': 'Déverrouillage d’un utilisateur',
	'users.move': 'Déplacement d’un utilisateur',
	'users.delete': 'Suppression d’un utilisateur',
	'users.offboard': 'Départ d’un utilisateur',
	'users.import': 'Import CSV d’utilisateurs',
	'groups.create': 'Création d’un groupe',
	'groups.update': 'Modification d’un groupe',
	'groups.delete': 'Suppression d’un groupe',
	'groups.members': 'Modification des membres d’un groupe',
	'ous.create': 'Création d’une unité d’organisation',
	'ous.update': 'Modification d’une unité d’organisation',
	'ous.delete': 'Suppression d’une unité d’organisation',
	'users.restore': 'Restauration d’un utilisateur (corbeille)',
	'groups.restore': 'Restauration d’un groupe (corbeille)',
	'ous.restore': 'Restauration d’une unité d’organisation (corbeille)',
	'recycle_bin.forget': 'Suppression définitive (corbeille)',
	'templates.create': 'Création d’un modèle de compte',
	'templates.update': 'Modification d’un modèle de compte',
	'templates.delete': 'Suppression d’un modèle de compte',
	'dns.create': 'Ajout d’un enregistrement DNS',
	'dns.delete': 'Suppression d’un enregistrement DNS',
	'dc.create': 'Ajout d’un contrôleur',
	'dc.replicate': 'Réplication forcée',
	'dc.fsmo_transfer': 'Transfert des rôles FSMO',
	'site.create': 'Création d’un site',
	'site.update': 'Modification d’un site',
	'site.delete': 'Suppression d’un site',
	'site.move_controller': 'Contrôleur placé dans un site',
	'subnet.create': 'Ajout d’un sous-réseau',
	'subnet.update': 'Modification d’un sous-réseau',
	'subnet.delete': 'Suppression d’un sous-réseau',
	'site_link.create': 'Création d’un lien de site',
	'site_link.update': 'Modification d’un lien de site',
	'site_link.delete': 'Suppression d’un lien de site',
	'dc.delete': 'Retrait d’un contrôleur',
	'dc.join': 'Rattachement d’un réplica depuis sa console',
	'dc.seen_address': 'Adresse vue d’un contrôleur (NAT)',
	'setup.replica': 'Initialisation en réplica',
	'dc.enroll_token': 'Jeton d’enrôlement d’un contrôleur',
	'dc.enroll': 'Enrôlement d’un contrôleur',
	'dc.install': 'Installation d’un contrôleur',
	'dc.job': 'Tâche d’un contrôleur',
	'dc.status': 'État d’un contrôleur',
	'endpoints.settings': 'Compte ACME',
	'dns_provider.create': 'Fournisseur DNS ajouté',
	'dns_provider.update': 'Fournisseur DNS modifié',
	'dns_provider.delete': 'Fournisseur DNS supprimé',
	'endpoint.create': 'Point d’entrée créé',
	'endpoint.renew': 'Renouvellement demandé',
	'endpoint.issue': 'Certificat émis',
	'endpoint.delete': 'Point d’entrée supprimé',
	'app_passwords.create': 'Mot de passe d’application créé',
	'app_passwords.revoke': 'Mot de passe d’application révoqué',
	'app_passwords.revoke_all': 'Mots de passe d’application révoqués',
	'auth_clients.create': 'Client d’authentification créé',
	'auth_clients.update': 'Client d’authentification modifié',
	'auth_clients.rotate': 'Jeton d’un client d’authentification renouvelé',
	'auth_clients.delete': 'Client d’authentification supprimé',
	'device_token.create': 'Jeton d’enrôlement créé',
	'device_token.delete': 'Jeton d’enrôlement révoqué',
	'device.enroll': 'Serveur inscrit',
	'device.delete': 'Serveur supprimé',
	'device_settings.update': 'Réglages des ordinateurs modifiés',
	'device.update_start': 'Mise à jour de l’agent demandée',
	'device.update_finish': 'Mise à jour de l’agent terminée',
	'device.update_pilot': 'Ordinateur pilote des mises à jour de l’agent',
	'device.update_retry': 'Mise à jour de l’agent relancée',
	'agent_update.settings': 'Réglages des mises à jour des agents',
	'device.laps_change': 'Mot de passe administrateur local changé',
	'device.laps_reveal': 'Mot de passe administrateur local affiché',
	'device.laps_rotate': 'Changement du mot de passe administrateur local demandé',
	'dc.laps_change': 'Mot de passe root d’un contrôleur changé',
	'dc.laps_reveal': 'Mot de passe root d’un contrôleur affiché',
	'dc.laps_rotate': 'Changement du mot de passe root d’un contrôleur demandé',
	'ssh.settings_update': 'Réglages de l’autorité SSH modifiés',
	'ssh.user_cert': 'Certificat SSH délivré',
	'ssh.user_cert.revoke': 'Révocation des certificats SSH d’un compte',
	'ssh_keys.add': 'Ajout d’une clé SSH',
	'ssh_keys.update': 'Modification d’une clé SSH',
	'ssh_keys.delete': 'Retrait d’une clé SSH',
	'ssh_keys.suspend_all': 'Clés SSH suspendues (compte désactivé)',
	'ssh_keys.restore_all': 'Clés SSH rétablies (compte réactivé)',
	'ssh_keys.delete_all': 'Clés SSH retirées (compte supprimé)',
	'ssh_keys.rename': 'Clés SSH : identifiant du compte changé',
	'ssh.host_cert': 'Certificat d’hôte SSH délivré',
	'ssh.cli_denied': 'Demande de certificat SSH refusée',
	'radius.settings_update': 'RADIUS activé ou désactivé',
	'radius.client_create': 'Client RADIUS ajouté',
	'radius.client_update': 'Client RADIUS modifié',
	'radius.client_secret': 'Secret d’un client RADIUS renouvelé',
	'radius.client_delete': 'Client RADIUS supprimé',
	'radius.rule_create': 'Politique RADIUS créée',
	'radius.rule_update': 'Politique RADIUS modifiée',
	'radius.rule_delete': 'Politique RADIUS supprimée',
	'radius.rules_order': 'Ordre des politiques RADIUS modifié',
	'radius.server_cert': 'Certificat RADIUS d’un contrôleur signé',
	'hbac_rule.create': 'Règle d’accès créée',
	'hbac_rule.update': 'Règle d’accès modifiée',
	'hbac_rule.delete': 'Règle d’accès supprimée',
	'sudo_rule.create': 'Règle sudo créée',
	'sudo_rule.update': 'Règle sudo modifiée',
	'sudo_rule.delete': 'Règle sudo supprimée',
	'elevation_rule.create': 'Règle d’élévation créée',
	'elevation_rule.update': 'Règle d’élévation modifiée',
	'elevation_rule.delete': 'Règle d’élévation supprimée',
	'elevation.request': 'Demande d’élévation',
	'elevation.approve': 'Élévation approuvée',
	'elevation.deny': 'Élévation refusée',
	'elevation.revoke': 'Élévation retirée',
	'elevation.cancel': 'Élévation annulée par le demandeur',
	'elevation.expire': 'Élévation expirée',
	'elevation.end': 'Élévation terminée (règle ou compte désactivé)',
	'elevation.notify': 'E-mail d’élévation',
	'ca_rule.create': 'Règle d’accès conditionnel créée',
	'ca_rule.update': 'Règle d’accès conditionnel modifiée',
	'ca_rule.delete': 'Règle d’accès conditionnel supprimée',
	'ca_network.create': 'Réseau nommé créé',
	'ca_network.update': 'Réseau nommé modifié',
	'ca_network.delete': 'Réseau nommé supprimé',
	'auto_group.create': 'Règle d’adhésion automatique créée',
	'auto_group.update': 'Règle d’adhésion automatique modifiée',
	'auto_group.delete': 'Règle d’adhésion automatique supprimée',
	'auto_group.sync': 'Membres mis à jour par une règle d’adhésion',
	'shared_mailbox.create': 'Boîte partagée créée',
	'shared_mailbox.update': 'Boîte partagée modifiée',
	'shared_mailbox.delete': 'Boîte partagée supprimée',
	'shared_mailbox.access': 'Accès à une boîte partagée modifiés',
	'shared_mailbox.ou': 'OU des boîtes partagées créée',
	'directory.bootstrap': 'Préparation de l’annuaire',
	'directory.admin_password': 'Affichage du mot de passe Administrator',
	'directory.admin_password_rotate': 'Renouvellement du mot de passe Administrator',
	'sso.settings': 'Réglages du SSO modifiés',
	'sso.kerberos.configure': 'Connexion Kerberos configurée',
	'sso.kerberos.rotate': 'Clé Kerberos du SSO renouvelée',
	'sso.kerberos.enable': 'Connexion Kerberos activée ou désactivée',
	'sso.kerberos.delete': 'Compte Kerberos du SSO supprimé',
	'sso.kerberos.names': 'Noms Kerberos du SSO mis à jour',
	'branding.update': 'Personnalisation modifiée',
	'webhook.create': 'Webhook ajouté',
	'webhook.update': 'Webhook modifié',
	'webhook.delete': 'Webhook supprimé',
	'webhook.secret': 'Nouveau secret de webhook',
	'webhook.test': 'Webhook testé',
	'webhook.redeliver': 'Envoi de webhook relancé',
	'smtp.settings': 'Serveur d’envoi d’e-mails modifié',
	'smtp.test': 'E-mail de test',
	'gelf.update': 'Export Graylog (GELF) modifié',
	'gelf.test': 'Message de test envoyé à Graylog',
	'backup.settings': 'Réglages des sauvegardes modifiés',
	'backup.destination.create': 'Destination de sauvegarde ajoutée',
	'backup.destination.update': 'Destination de sauvegarde modifiée',
	'backup.destination.delete': 'Destination de sauvegarde supprimée',
	'backup.destination.test': 'Destination de sauvegarde testée',
	'backup.start': 'Sauvegarde lancée',
	'update.check': 'Recherche de mises à jour',
	'update.start': 'Mise à jour lancée',
	'update.finish': 'Mise à jour terminée',
	'audit.anchor': 'Point d’ancrage du journal signé',
	'retention.update': 'Durées de conservation modifiées',
	'retention.purge': 'Journaux expirés purgés',
	'privacy.create': 'Demande de personne enregistrée',
	'privacy.update': 'Demande de personne modifiée',
	'privacy.extend': 'Délai d’une demande prolongé',
	'privacy.reject': 'Demande de personne refusée',
	'privacy.export': 'Données d’une personne exportées',
	'privacy.complete': 'Demande d’accès close',
	'privacy.erase': 'Données d’une personne effacées',
	'security_score.resolve': 'Point du score de sécurité traité',
	'security_score.unresolve': 'Traitement d’un point du score annulé',
	'backup.run': 'Sauvegarde terminée',
	'backup.download': 'Archive de sauvegarde téléchargée',
	'backup.restore_test': 'Restauration testée',
	'password_policy.domain': 'Politique de mot de passe du domaine modifiée',
	'password_policy.create': 'Politique de mot de passe affinée créée',
	'password_policy.update': 'Politique de mot de passe affinée modifiée',
	'password_policy.delete': 'Politique de mot de passe affinée supprimée',
	'settings.update': 'Paramètres de l’organisation modifiés',
	'sso.client.create': 'Application SSO créée',
	'sso.client.update': 'Application SSO modifiée',
	'sso.client.delete': 'Application SSO supprimée',
	'sso.client.secret': 'Secret client régénéré',
	'sso.sign_in': 'Connexion SSO',
	'sso.app_access': 'Accès à une application SSO',
	'sso.session.revoke': 'Session SSO révoquée',
	'sso.session.revoke_all': 'Sessions SSO d’un utilisateur révoquées',
	'sso.session.revoke_others': 'Autres sessions SSO fermées',
	'user.mfa.enable': 'Double authentification activée (utilisateur)',
	'user.mfa.recovery_codes': 'Nouveaux codes de secours (utilisateur)',
	'user.mfa.reset': 'Double authentification réinitialisée (utilisateur)',
	'user.passkey.add': 'Passkey enregistrée',
	'user.passkey.rename': 'Passkey renommée',
	'user.passkey.delete': 'Passkey retirée',
	'user.tap.create': 'Passe d’accès temporaire créé',
	'user.tap.revoke': 'Passe d’accès temporaire retiré'
};

// DNS provider kinds (ids from GET /endpoints): help, then the label,
// placeholder and help of each field. {domain} is the public mail domain.
export interface DNSFieldText {
	label: string;
	placeholder?: string;
	help?: string;
}
export const dnsKindTexts: Record<string, { help: string; zonesHelp?: string; fields: Record<string, DNSFieldText> }> = {
	powerdns: {
		help: 'API HTTP de PowerDNS Authoritative (api=yes et api-key dans pdns.conf).',
		fields: {
			api_url: { label: 'URL de l’API', placeholder: 'https://dns.{domain}:8081' },
			server_id: { label: 'Identifiant du serveur', placeholder: 'localhost' },
			api_key: { label: 'Clé d’API', placeholder: 'X-API-Key de PowerDNS' }
		}
	},
	rfc2136: {
		help: 'Mises à jour dynamiques signées TSIG (BIND, Knot, PowerDNS en mode DNS UPDATE…). Le serveur doit autoriser la clé à modifier les enregistrements TXT _acme-challenge (update-policy).',
		zonesHelp: 'Ce protocole ne liste pas les zones : indiquez celles que la clé peut modifier.',
		fields: {
			server: { label: 'Serveur DNS primaire', placeholder: 'ns1.{domain}:53', help: 'Le serveur qui accepte les mises à jour (port 53 par défaut).' },
			tsig_key_name: { label: 'Nom de la clé TSIG', placeholder: 'libreds-acme' },
			tsig_algorithm: { label: 'Algorithme TSIG' },
			tsig_secret: { label: 'Secret TSIG', placeholder: 'secret en base64 (tsig-keygen)' }
		}
	},
	ovh: {
		help: 'API OVHcloud. Créez un jeton avec les droits GET, POST et DELETE sur /domain/zone/* (et GET /domain/zone) : l’application key, son secret et la consumer key.',
		fields: {
			endpoint: { label: 'Région de l’API' },
			application_key: { label: 'Application key' },
			application_secret: { label: 'Application secret' },
			consumer_key: { label: 'Consumer key' }
		}
	},
	cloudflare: {
		help: 'Jeton d’API Cloudflare avec la permission Zone → DNS → Edit, limité aux zones concernées.',
		fields: { api_token: { label: 'Jeton d’API' } }
	},
	gandi: {
		help: 'Jeton d’accès personnel Gandi (PAT) avec le droit de gérer la configuration DNS des domaines.',
		fields: { api_token: { label: 'Jeton d’accès personnel' } }
	}
};

export const failureReasons: Record<string, string> = {
	unknown_account: 'compte inconnu',
	bad_password: 'mot de passe incorrect',
	locked: 'compte verrouillé',
	disabled: 'compte désactivé',
	bad_totp: 'code TOTP incorrect',
	bad_recovery_code: 'code de secours incorrect',
	invalid_token: 'jeton incorrect',
	hostname_mismatch: 'nom d’hôte différent',
	throttled: 'trop d’essais, nouvel essai retardé',
	invalid_credentials: 'identifiant ou mot de passe incorrect',
	account_disabled: 'compte désactivé ou expiré',
	service_account: 'compte de service (pas de connexion SSO)',
	bad_code: 'code de double authentification incorrect',
	too_many_codes: 'trop de codes incorrects',
	app_not_allowed: 'application non autorisée pour ce compte',
	conditional_access: 'bloquée par l’accès conditionnel',
	ca_certificate_required: 'carte à puce exigée (accès conditionnel)',
	ca_mfa_required: 'double authentification demandée (accès conditionnel)',
	passkey_failed: 'passkey refusée',
	passkey_cloned: 'passkey refusée (compteur revenu en arrière : clé copiée ?)',
	invalid_tap: 'passe d’accès incorrect',
	tap_not_started: 'passe d’accès pas encore valable'
};

/** Automatic membership: attributes, operators, states, sync errors. */
export const autoAttributes: Record<string, string> = {
	department: 'Service',
	title: 'Fonction',
	company: 'Société',
	office: 'Bureau',
	city: 'Ville',
	country: 'Pays',
	employee_type: 'Type d’employé',
	mail_domain: 'Domaine de l’e-mail',
	ou: 'Unité d’organisation',
	state: 'État du compte'
};
export const autoOperators: Record<string, string> = {
	equals: 'est égal à',
	not_equals: 'est différent de',
	starts_with: 'commence par',
	contains: 'contient',
	in: 'fait partie de',
	not_in: 'ne fait pas partie de',
	empty: 'est vide',
	not_empty: 'n’est pas vide',
	under: 'est dans (sous-OU comprises)',
	not_under: 'n’est pas dans (sous-OU comprises)'
};
export const autoOperatorsFor: Record<string, string[]> = {
	text: ['equals', 'not_equals', 'starts_with', 'contains', 'in', 'not_in', 'empty', 'not_empty'],
	mail_domain: ['equals', 'not_equals', 'in', 'not_in', 'empty', 'not_empty'],
	ou: ['under', 'not_under'],
	state: ['equals']
};
export const autoStates: Record<string, string> = {
	enabled: 'actif (ni désactivé ni expiré)',
	disabled: 'désactivé ou expiré'
};
export const autoSyncErrors: Record<string, string> = {
	group_missing: 'Le groupe n’existe plus dans l’annuaire.',
	privileged: 'Le groupe est devenu un groupe d’administration (ou membre de l’un d’eux) : règle suspendue.',
	builtin: 'Groupe intégré de l’annuaire : règle suspendue.',
	unknown_ou: 'Une unité d’organisation de la règle n’existe plus : modifiez la règle.',
	no_accounts: 'L’annuaire n’a renvoyé aucun compte : rien n’a été changé par prudence.',
	directory: 'Annuaire injoignable lors de la dernière évaluation.'
};

/** Conditional access: states, conditions, actions, outcomes. */
export const caStates: Record<string, { label: string; chip: string }> = {
	on: { label: 'Activée', chip: 'ok' },
	report: { label: 'Rapport seul', chip: 'warn' },
	off: { label: 'Désactivée', chip: '' }
};
export const caConditions: Record<string, string> = {
	always: 'Toujours',
	outside_networks: 'Hors des réseaux nommés',
	inside_networks: 'Depuis les réseaux nommés',
	new_ip: 'Adresse IP inhabituelle (jamais vue en 30 jours)',
	not_domain_device: 'Hors d’un ordinateur du domaine (sans Kerberos)'
};
export const caActions: Record<string, string> = {
	mfa: 'Exiger la double authentification',
	smartcard: 'Exiger une carte à puce',
	block: 'Bloquer'
};
/** Short forms for tables. */
export const caConditionsShort: Record<string, string> = {
	always: 'Toujours',
	outside_networks: 'Hors des réseaux',
	inside_networks: 'Depuis les réseaux',
	new_ip: 'Adresse IP inhabituelle',
	not_domain_device: 'Hors ordinateur du domaine'
};
export const caActionsShort: Record<string, string> = {
	mfa: 'Double authentification',
	smartcard: 'Carte à puce',
	block: 'Bloquer'
};
export const caOutcomes: Record<string, string> = {
	satisfied: 'satisfaite',
	required: 'exigée',
	blocked: 'bloquée'
};

/** Where a sign-in took place (sign-in log). */
export const signInSources: Record<string, string> = {
	console: 'Console LibreDS',
	sso: 'SSO · Mon espace',
	app: 'Application'
};

/** Sign-in methods: console (password, totp, recovery_code) and single sign-on (RFC 8176 amr). */
export const signInMethods: Record<string, string> = {
	password: 'Mot de passe',
	totp: 'Application TOTP',
	recovery_code: 'Code de secours',
	pwd: 'Mot de passe',
	otp: 'Application TOTP',
	recovery: 'Code de secours',
	wia: 'Kerberos (session Windows/Linux)',
	sc: 'Carte à puce',
	swk: 'Fichier .p12',
	passkey: 'Passkey',
	tap: 'Passe d’accès temporaire'
};

/** Browser and system of a user agent, in short ("Firefox · Windows"). */
export function describeAgent(ua?: string): string {
	if (!ua) return '';
	const browsers: [RegExp, string][] = [
		[/Edg\//, 'Edge'], [/OPR\/|Opera/, 'Opera'], [/Firefox\//, 'Firefox'], [/Chrome\//, 'Chrome'], [/Safari\//, 'Safari'],
		[/^curl\//, 'curl'], [/libreds-cli/, 'libreds-cli'], [/Go-http-client/, 'Client Go']
	];
	const systems: [RegExp, string][] = [
		[/Windows/, 'Windows'], [/Android/, 'Android'], [/iPhone|iPad/, 'iOS'], [/Mac OS X|Macintosh/, 'macOS'],
		[/Ubuntu/, 'Ubuntu'], [/Fedora/, 'Fedora'], [/CrOS/, 'ChromeOS'], [/Linux/, 'Linux']
	];
	const b = browsers.find(([re]) => re.test(ua))?.[1];
	const o = systems.find(([re]) => re.test(ua))?.[1];
	const parts = [b, o].filter(Boolean);
	return parts.length ? parts.join(' · ') : ua.slice(0, 40);
}

// Same order and wording as the reference mock-up.
export const passwordRules = [
	{ key: 'too_short', label: '12 caractères minimum' },
	{ key: 'no_upper', label: 'Une majuscule' },
	{ key: 'no_lower', label: 'Une minuscule' },
	{ key: 'no_digit', label: 'Un chiffre' },
	{ key: 'no_special', label: 'Un caractère spécial' },
	{ key: 'contains_username', label: 'Sans l’identifiant' }
];

const dateFmt = new Intl.DateTimeFormat('fr-FR', { dateStyle: 'short', timeStyle: 'medium' });

/** A size in bytes, in French units (Ko, Mo, Go). */
export function formatBytes(n?: number | null): string {
	if (n == null) return '—';
	if (n < 1024) return `${n} o`;
	const units = ['Ko', 'Mo', 'Go', 'To'];
	let v = n / 1024;
	let i = 0;
	while (v >= 1024 && i < units.length - 1) {
		v /= 1024;
		i++;
	}
	return `${v.toLocaleString('fr-FR', { maximumFractionDigits: v < 10 ? 1 : 0 })} ${units[i]}`;
}

export function formatDate(iso?: string | null): string {
	if (!iso) return '—';
	return dateFmt.format(new Date(iso));
}

const dayFmt = new Intl.DateTimeFormat('fr-FR', { dateStyle: 'short' });

/** The day only (certificate validity). */
export function formatDay(iso?: string | null): string {
	if (!iso) return '—';
	return dayFmt.format(new Date(iso));
}

export function relative(iso?: string | null): string {
	if (!iso) return 'jamais';
	const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
	if (s < 60) return 'à l’instant';
	if (s < 3600) return `il y a ${Math.floor(s / 60)} min`;
	if (s < 86400) return `il y a ${Math.floor(s / 3600)} h`;
	if (s < 172800) return 'hier';
	return `il y a ${Math.floor(s / 86400)} jours`;
}

// Application password usages, in the order of the forms.
export const appUsages: { key: 'imap' | 'pop3' | 'smtp' | 'dav'; label: string; help: string }[] = [
	{ key: 'imap', label: 'IMAP', help: 'lire la messagerie' },
	{ key: 'smtp', label: 'SMTP', help: 'envoyer des e-mails' },
	{ key: 'pop3', label: 'POP3', help: 'relever la messagerie' },
	{ key: 'dav', label: 'CalDAV / CardDAV', help: 'agendas et contacts' }
];
export const appUsageLabel = (u: string) => appUsages.find((x) => x.key === u)?.label ?? u;

// Expiry choices for a new application password (days, 0 = never).
export const appExpiries: [number, string][] = [
	[0, 'Jamais'],
	[30, '30 jours'],
	[90, '90 jours'],
	[180, '6 mois'],
	[365, '1 an'],
	[730, '2 ans']
];

// Permissions a service account can receive as OAuth 2.0 scopes.
export const scopeLabels: Record<string, string> = {
	'system.read': 'Lire l’état du système',
	'audit.read': 'Lire le journal d’audit',
	'tasks.read': 'Lire les tâches',
	'tasks.write': 'Acquitter les tâches en échec',
	'admins.read': 'Lire les administrateurs',
	'roles.read': 'Lire les rôles',
	'users.read': 'Lire l’annuaire',
	'users.write': 'Gérer les utilisateurs',
	'users.password': 'Réinitialiser les mots de passe',
	'users.mfa': 'Réinitialiser la double authentification',
	'groups.write': 'Gérer les groupes',
	'dns.read': 'Lire le DNS',
	'dns.write': 'Gérer le DNS',
	'devices.read': 'Lire les ordinateurs',
	'devices.write': 'Gérer les ordinateurs',
	'devices.enroll': 'Créer et révoquer les jetons d’inscription des ordinateurs (seulement)',
	'devices.secrets': 'Afficher et renouveler les mots de passe administrateur local',
	'policies.write': 'Gérer les règles d’accès, sudo et d’élévation',
	'elevation.approve': 'Approuver les élévations temporaires',
	'sso.read': 'Lire les applications SSO',
	'smartcards.read': 'Lire les cartes à puce',
	'smartcards.write': 'Gérer les cartes à puce (codes d’enrôlement, suspension, révocation)'
};

export const clientKinds: { key: 'web' | 'spa' | 'service' | 'saml'; label: string; help: string }[] = [
	{ key: 'web', label: 'Application web', help: 'Application avec une partie serveur : flux code d’autorisation avec secret client (PKCE accepté).' },
	{ key: 'spa', label: 'Application navigateur ou mobile', help: 'Client public sans secret : flux code d’autorisation avec PKCE obligatoire.' },
	{ key: 'service', label: 'Compte de service', help: 'Script, agent ou API : client credentials, portées = permissions LibreDS.' },
	{ key: 'saml', label: 'Application SAML 2.0', help: 'Application qui ne connaît que SAML : LibreDS est son fournisseur d’identité (assertions signées, déconnexion unique).' }
];
export const clientKindLabel = (k: string) => clientKinds.find((x) => x.key === k)?.label ?? k;

// RADIUS: why an authentication was refused, and how it was made.
export const radiusReasons: Record<string, string> = {
	bad_password: 'mot de passe incorrect',
	account_disabled: 'compte désactivé',
	account_locked: 'compte verrouillé',
	password_expired: 'mot de passe expiré',
	account_expired: 'compte expiré',
	no_rule: 'aucune politique',
	unknown_user: 'compte inconnu',
	certificate_refused: 'certificat refusé (carte suspendue, révoquée ou remplacée)',
	error: 'erreur'
};
export const radiusMethods: Record<string, string> = { peap: 'PEAP-MSCHAPv2', mschap: 'MS-CHAP', pap: 'PAP', tls: 'EAP-TLS' };
export const tacacsReasons: Record<string, string> = {
	...radiusReasons,
	no_rule: 'aucune règle',
	command_denied: 'commande non autorisée',
	unsupported: 'demande non prise en charge'
};
export const tacacsKinds: Record<string, string> = { login: 'Connexion', command: 'Commande', accounting: 'Comptabilité' };
export const tacacsAccounting: Record<string, string> = { start: 'Début', stop: 'Fin', update: 'Suivi' };

/** Kind of a smart card, as shown next to its number. */
export const smartcardKinds: Record<string, string> = { piv: 'PIV', token: 'token', file: 'fichier .p12' };

/** States of a smart card: label and chip class. */
export const smartcardStatus: Record<string, [string, string]> = {
	pending: ['Enrôlement en cours', 'warn'],
	active: ['Active', 'ok'],
	suspended: ['Suspendue', 'warn'],
	revoked: ['Révoquée', 'bad']
};

/** Why a smart card was suspended or revoked. */
export const smartcardReasons: Record<string, string> = {
	key_compromise: 'perdue ou volée',
	departure: 'départ',
	superseded: 'remplacée',
	cessation: 'retirée',
	account_disabled: 'compte désactivé'
};

/** Reasons an administrator can give to revoke a card. */
export const smartcardRevokeReasons: [string, string][] = [
	['key_compromise', 'Perdue ou volée'],
	['cessation', 'Rendue ou retirée'],
	['departure', 'Départ de la personne']
];

// Temporary elevation statuses: label and chip colour.
export const elevationStatuses: Record<string, { label: string; chip: string }> = {
	pending: { label: 'En attente', chip: 'warn' },
	active: { label: 'Active', chip: 'ok' },
	denied: { label: 'Refusée', chip: 'bad' },
	expired: { label: 'Expirée', chip: '' },
	revoked: { label: 'Retirée', chip: 'bad' },
	cancelled: { label: 'Annulée', chip: '' }
};

/** What happened to an elevation request, in a few words. */
export function elevationDetail(e: {
	status: string;
	answer_by?: string;
	expires_at?: string;
	decided_by: string;
	decided_at?: string;
	ended_at?: string;
	ended_by: string;
	user_login: string;
}): string {
	const by = (who: string) => (who && who !== 'system' ? ` par ${who}` : '');
	switch (e.status) {
		case 'pending':
			return `réponse attendue avant le ${formatDate(e.answer_by)}`;
		case 'active':
			return `jusqu’au ${formatDate(e.expires_at)}${by(e.decided_by) ? ` · approuvée${by(e.decided_by)}` : ''}`;
		case 'denied':
			return `le ${formatDate(e.decided_at)}${by(e.decided_by)}`;
		case 'expired':
			return e.decided_at ? `terminée le ${formatDate(e.ended_at ?? e.expires_at)}` : 'sans réponse en 24 h';
		case 'revoked':
			return `le ${formatDate(e.ended_at)}${by(e.ended_by)}`;
		case 'cancelled':
			return e.ended_by === e.user_login ? `par le demandeur le ${formatDate(e.ended_at)}` : `le ${formatDate(e.ended_at)}${by(e.ended_by)}`;
	}
	return '';
}

// Webhooks: the reason of a failed attempt.
export const webhookErrors: Record<string, string> = {
	http_status: 'réponse en erreur',
	redirect: 'redirection refusée : donnez l’adresse finale',
	timeout: 'pas de réponse en 10 s',
	dns: 'nom introuvable (DNS)',
	refused: 'connexion refusée',
	connection: 'connexion impossible',
	tls: 'échec du chiffrement TLS',
	tls_certificate: 'certificat non reconnu : ajoutez son autorité',
	invalid_url: 'adresse invalide'
};

export const webhookFieldErrors: Record<string, string> = {
	required: 'Obligatoire.',
	invalid: 'Valeur invalide.',
	too_long: 'Trop long.',
	too_many: 'Trop d’événements (100 au plus).',
	https_required: 'HTTPS obligatoire (HTTP seulement vers ce serveur : localhost, 127.0.0.1).',
	credentials: 'Retirez l’identifiant et le mot de passe de l’adresse : la signature authentifie les envois.'
};

export const webhookStates: Record<string, { label: string; chip: string }> = {
	pending: { label: 'En attente', chip: 'warn' },
	delivered: { label: 'Livré', chip: 'ok' },
	failed: { label: 'Abandonné', chip: 'bad' }
};

// Webhooks: families of audit actions offered as checkboxes.
export const webhookFamilies: { key: string; label: string; help: string; events: string[] }[] = [
	{ key: 'users', label: 'Utilisateurs', help: 'création, modification, mot de passe, désactivation, départ, MFA', events: ['users.*', 'user.*', 'templates.*'] },
	{ key: 'groups', label: 'Groupes et OU', help: 'groupes, membres, unités d’organisation, adhésion automatique, corbeille', events: ['groups.*', 'ous.*', 'auto_group.*', 'recycle_bin.*'] },
	{ key: 'mailboxes', label: 'Boîtes partagées', help: 'boîtes, membres et accès', events: ['shared_mailbox.*'] },
	{ key: 'credentials', label: 'Mots de passe et clés', help: 'mots de passe d’application, clés SSH, politique de mots de passe', events: ['app_passwords.*', 'ssh_keys.*', 'password_policy.*'] },
	{ key: 'devices', label: 'Ordinateurs', help: 'inscription, suppression, LAPS, jetons', events: ['device.*', 'devices.*', 'device_token.*', 'device_settings.*'] },
	{ key: 'elevation', label: 'Élévation temporaire', help: 'demandes, approbations, fins, règles', events: ['elevation.*', 'elevation_rule.*'] },
	{ key: 'policies', label: 'Politiques d’accès', help: 'HBAC, sudo, accès conditionnel', events: ['hbac_rule.*', 'sudo_rule.*', 'ca_rule.*', 'ca_network.*', 'policies.*'] },
	{ key: 'sso', label: 'SSO et applications', help: 'chaque connexion au SSO et aux applications, réglages des applications, sessions', events: ['sso.*', 'auth_clients.*'] },
	{ key: 'smartcards', label: 'Cartes à puce', help: 'enrôlement, suspension, révocation, déblocage', events: ['smartcard.*', 'smartcards.*'] },
	{ key: 'network', label: 'RADIUS et TACACS+', help: 'clients, équipements, politiques', events: ['radius.*', 'tacacs.*'] },
	{ key: 'ssh', label: 'Autorité SSH', help: 'certificats, réglages', events: ['ssh.*'] },
	{ key: 'console', label: 'Console', help: 'connexions des administrateurs, comptes et rôles', events: ['auth.*', 'admin.*', 'roles.*'] },
	{ key: 'infra', label: 'Contrôleurs, DNS et points d’entrée', help: 'contrôleurs, DNS, certificats publics', events: ['dc.*', 'dns.*', 'dns_provider.*', 'endpoint.*', 'endpoints.*', 'directory.*'] },
	{ key: 'operations', label: 'Exploitation', help: 'sauvegardes, e-mails, paramètres, personnalisation, tâches, webhooks', events: ['backup.*', 'smtp.*', 'settings.*', 'branding.*', 'tasks.*', 'setup.*', 'system.*', 'webhook.*'] }
];

/** GELF streams: label and what they hold. */
export const gelfStreams: { key: string; label: string; hint: string }[] = [
	{ key: 'audit', label: 'Journal d’audit', hint: 'Chaque action d’administration (qui, quoi, quand, adresse)' },
	{ key: 'sign_ins', label: 'Journal des connexions', hint: 'Connexions à la console, au SSO et aux applications, réussies et refusées' },
	{ key: 'attempts', label: 'Tentatives de connexion', hint: 'Chaque essai avec l’identifiant saisi, comptes inconnus compris (console, SSO, messagerie)' },
	{ key: 'tokens', label: 'Mauvais jetons', hint: 'Requêtes refusées pour un jeton invalide ou expiré (API, agents, compagnons, inscriptions, clients OAuth)' },
	{ key: 'health', label: 'Alertes de santé', hint: 'Ouverture et résolution de chaque alerte' },
	{ key: 'network', label: 'RADIUS / TACACS+', hint: 'Authentifications Wi-Fi, VPN et équipements réseau' }
];

/** Transport errors of the GELF export. */
export const gelfErrors: Record<string, string> = {
	dns: 'nom du serveur introuvable',
	refused: 'connexion refusée (port fermé ou entrée GELF arrêtée)',
	timeout: 'le serveur ne répond pas',
	tls: 'échec du chiffrement TLS',
	tls_certificate: 'certificat du serveur non reconnu (ajoutez son autorité)',
	connection: 'connexion impossible',
	too_large: 'message trop grand pour UDP'
};

export const alertDomains: Record<string, string> = {
	controllers: 'Contrôleurs',
	certificates: 'Certificats',
	backups: 'Sauvegardes',
	tasks: 'Tâches',
	mail: 'E-mails',
	webhooks: 'Webhooks',
	devices: 'Ordinateurs',
	network: 'RADIUS / TACACS+',
	sso: 'SSO',
	export: 'Export',
	updates: 'Mises à jour',
	compliance: 'Conformité'
};

export const alertSeverities: Record<string, [string, string]> = {
	critical: ['Critique', 'bad'],
	warning: ['Attention', 'warn'],
	info: ['Info', '']
};

/** French text of a health alert (the API's message is in English). */
export function alertText(a: { kind: string; subject?: string; message: string; details?: Record<string, unknown> }): string {
	const s = a.subject ?? '';
	const d = a.details ?? {};
	const n = (k: string) => Number(d[k] ?? 0);
	const date = (k: string) => (d[k] ? formatDate(String(d[k])) : '');
	switch (a.kind) {
		case 'controller_failed': return `Contrôleur ${s} : installation en échec`;
		case 'controller_unreachable': return `Contrôleur ${s} injoignable` + (d.last_seen_at ? ` (vu le ${date('last_seen_at')})` : '');
		case 'samba_stopped': return `Contrôleur ${s} : Samba est arrêté`;
		case 'replication_failed': return `Contrôleur ${s} : réplication en échec (${(d.links as unknown[] | undefined)?.length ?? 1} lien(s))`;
		case 'sysvol_failed': return `Contrôleur ${s} : synchronisation SYSVOL en échec`;
		case 'controller_errors': return `Contrôleur ${s} : ${((d.errors as string[] | undefined) ?? []).join(' ; ')}`;
		case 'controller_outdated': return `Contrôleur ${s} : version plus ancienne que la console`;
		case 'single_controller': return 'Un seul contrôleur de domaine : aucun réplica';
		case 'certificate_expiring': return `Certificat de ${s} : expire le ${date('not_after')}`;
		case 'certificate_expired': return `Certificat de ${s} expiré`;
		case 'certificate_failed': return `Certificat de ${s} : émission en échec`;
		case 'backup_failed': return 'La dernière sauvegarde a échoué';
		case 'backup_partial': return 'La dernière sauvegarde est partielle';
		case 'backup_missing': return 'Aucune sauvegarde réussie depuis 7 jours';
		case 'tasks_failed': return `${n('count')} tâche(s) en échec non acquittée(s)`;
		case 'smtp_failed': return 'Les e-mails ne partent plus (serveur SMTP en échec)';
		case 'webhook_failing': return `Webhook ${String(d.name ?? s)} en échec (${n('failures')} essais)`;
		case 'devices_silent': return `${n('count')} ordinateur(s) sans nouvelles depuis 3 jours`;
		case 'devices_errors': return `${n('count')} ordinateur(s) n’appliquent pas leur politique`;
		case 'agent_updates_failed': return `${n('count')} mise(s) à jour d’agent en échec`;
		case 'radius_failed': return `Serveur RADIUS de ${s} : ${d.running ? String(d.error ?? '') : 'arrêté'}`;
		case 'tacacs_failed': return `Serveur TACACS+ de ${s} : ${d.running ? String(d.error ?? '') : 'arrêté'}`;
		case 'sso_not_installed': return 'SSO activé mais Hydra (libreds-hydra) n’est pas installé';
		case 'sso_down': return 'Le SSO (Hydra) ne répond pas';
		case 'gelf_failing': return `Export Graylog en échec : ${gelfErrors[String(d.error ?? '')] ?? String(d.error ?? '')}`;
		case 'gelf_dropped': return `${n('dropped')} événement(s) non exporté(s) : file d’attente pleine`;
		case 'update_available': return `LibreDS ${String(d.latest ?? '')} est disponible`;
		case 'audit_chain_broken': return `Journal d’audit : la vérification a trouvé ${n('problems')} anomalie(s)`;
		case 'audit_unsealed': return `${n('count')} événement(s) d’audit attendent d’être scellés depuis plus de 15 min`;
		case 'privacy_overdue': return `${n('count')} demande(s) de personnes en retard`;
		case 'privacy_due_soon': return `${n('count')} demande(s) de personnes à traiter sous 7 jours`;
	}
	return a.message;
}
