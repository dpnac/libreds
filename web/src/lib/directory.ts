// Helpers shared by the directory pages (users, groups, OUs).
import type { DirGroup, DirOU, DirUser } from './api.ts';
import { ApiError } from './api.ts';
import { errorMessage } from './i18n.ts';

// Value of the first RDN: "CN=Jean Dupont,OU=…" → "Jean Dupont".
export function rdnValue(dn: string): string {
	const m = /^[^=]+=((?:\\.|[^,])*)/.exec(dn);
	return m ? m[1].replace(/\\(.)/g, '$1') : dn;
}

// Readable path of a container below the domain: "Utilisateurs / Agence Lyon".
export function ouPath(dn: string, base: string): string {
	if (!dn) return '';
	if (dn.toLowerCase() === base.toLowerCase()) return 'Racine du domaine';
	const rest = dn.slice(0, dn.length - base.length - 1);
	const parts: string[] = [];
	for (const m of rest.matchAll(/[^=]+=((?:\\.|[^,])*),?/g)) parts.unshift(m[1].replace(/\\(.)/g, '$1'));
	return parts.join(' / ');
}

// Domain naming context (DC=…) of a DN.
export function baseDN(dn: string): string {
	const i = dn.toUpperCase().indexOf('DC=');
	return i >= 0 ? dn.slice(i) : '';
}

// Objects created by Samba itself: built-in ones, and those left in the
// default containers (CN=Users, CN=Builtin), such as DnsAdmins.
export const isSystem = (o: { builtin: boolean; ou: string }) => o.builtin || /^CN=(Users|Builtin),DC=/i.test(o.ou);

export const sameDN = (a?: string, b?: string) => !!a && !!b && a.toLowerCase() === b.toLowerCase();

export function userStatus(u: DirUser): [string, string] {
	if (u.shared_mailbox) return ['Boîte partagée', ''];
	if (!u.enabled) return ['Désactivé', ''];
	if (u.locked) return ['Verrouillé', 'bad'];
	if (u.expires && new Date(u.expires).getTime() <= Date.now()) return ['Compte expiré', 'bad'];
	if (u.must_change_password) return ['Mot de passe à changer', 'warn'];
	return ['Actif', 'ok'];
}

export function userInitials(u: DirUser): string {
	const a = u.given_name?.[0] ?? '';
	const b = u.family_name?.[0] ?? '';
	return (a + b || u.login.slice(0, 2)).toUpperCase();
}

// Members of a group, nested groups expanded (cycles are ignored).
export function effectiveMembers(g: DirGroup, groups: Map<string, DirGroup>): Set<string> {
	const out = new Set<string>();
	const seen = new Set<string>();
	const walk = (x: DirGroup) => {
		if (seen.has(x.dn.toLowerCase())) return;
		seen.add(x.dn.toLowerCase());
		for (const m of x.members ?? []) {
			const sub = groups.get(m.toLowerCase());
			if (sub) walk(sub);
			else out.add(m.toLowerCase());
		}
	};
	walk(g);
	return out;
}

export const byDN = <T extends { dn: string }>(xs: T[]) => new Map(xs.map((x) => [x.dn.toLowerCase(), x]));

// OUs sorted as a tree (parent first), with their depth below the domain.
export function ouTree(ous: DirOU[], base: string): { ou: DirOU; depth: number }[] {
	const children = new Map<string, DirOU[]>();
	for (const o of ous) {
		const k = o.parent.toLowerCase();
		children.set(k, [...(children.get(k) ?? []), o]);
	}
	const out: { ou: DirOU; depth: number }[] = [];
	const walk = (parent: string, depth: number) => {
		const kids = (children.get(parent.toLowerCase()) ?? []).sort(
			(a, b) => Number(a.container) - Number(b.container) || a.name.localeCompare(b.name, 'fr')
		);
		for (const o of kids) {
			out.push({ ou: o, depth });
			walk(o.dn, depth + 1);
		}
	};
	walk(base, 0);
	return out;
}

const fieldLabels: Record<string, string> = {
	laps_max_age_days: 'Durée de validité',
	laps_after_read_hours: 'Changement après affichage',
	given_name: 'Prénom',
	family_name: 'Nom',
	login: 'Identifiant',
	mail: 'E-mail',
	aliases: 'Alias',
	notify_email: 'Adresse à prévenir',
	name: 'Nom',
	ou: 'Unité d’organisation',
	groups: 'Groupes',
	csv: 'Fichier CSV',
	actions: 'Actions',
	value: 'Valeur',
	type: 'Type',
	ttl: 'TTL',
	hostname: 'Nom d’hôte',
	service: 'Service',
	email: 'E-mail du compte',
	kind: 'Type',
	zones: 'Zones',
	api_url: 'URL de l’API',
	server_id: 'Identifiant du serveur',
	api_key: 'Clé d’API',
	api_token: 'Jeton d’API',
	server: 'Serveur DNS primaire',
	tsig_key_name: 'Nom de la clé TSIG',
	tsig_algorithm: 'Algorithme TSIG',
	tsig_secret: 'Secret TSIG',
	endpoint: 'Région de l’API',
	application_key: 'Application key',
	application_secret: 'Application secret',
	consumer_key: 'Consumer key',
	address: 'Adresse IP',
	usages: 'Usages',
	allowed_networks: 'Réseaux autorisés',
	expires_in_days: 'Expiration',
	expires_in_hours: 'Validité',
	uses: 'Nombre de serveurs',
	hosts: 'Serveurs',
	issuer: 'Adresse de l’émetteur',
	session_hours: 'Durée de session',
	redirect_uris: 'URLs de redirection',
	post_logout_uris: 'URLs après déconnexion',
	backchannel_logout_uri: 'URL de déconnexion (back-channel)',
	home_url: 'Adresse d’accueil',
	entity_id: 'Entity ID',
	certificate: 'Certificat',
	slo_url: 'Service de déconnexion (SLO)',
	slo_binding: 'Liaison de déconnexion',
	name_id: 'Identifiant (NameID)',
	attributes: 'Noms des attributs',
	signing: 'Signature',
	encrypt: 'Chiffrement de l’assertion',
	saml: 'Réglages SAML',
	allowed_groups: 'Groupes autorisés',
	scopes: 'Portées',
	enabled: 'Activation',
	groups_claim: 'Groupes envoyés',
	token_auth: 'Envoi du secret',
	client_credentials: 'Jetons sans utilisateur',
	scope: 'Portées demandées',
	user: 'Utilisateur',
	account: 'Compte de service',
	display_name: 'Nom affiché',
	primary_color: 'Couleur principale',
	background_color: 'Couleur de fond',
	welcome_text: 'Message d’accueil',
	help_text: 'Texte d’aide',
	footer: 'Pied de page',
	links: 'Liens',
	logo: 'Logo',
	background: 'Image de fond',
	secret: 'Secret partagé',
	description: 'Description',
	vlan: 'VLAN',
	clients: 'Clients RADIUS',
	devices: 'Équipements',
	privilege: 'Niveau de privilège',
	allow_commands: 'Commandes autorisées',
	deny_commands: 'Commandes interdites',
	ids: 'Ordre',
	service_ous: 'OU des comptes de service',
	public_key: 'Clé publique',
	comment: 'Nom de la clé',
	from: 'Adresses autorisées',
	reason: 'Motif',
	hours: 'Durée',
	max_hours: 'Durée maximale',
	note: 'Commentaire',
	rule_id: 'Règle',
	grants: 'Accès',
	cidrs: 'Plages d’adresses',
	include_groups: 'Groupes concernés',
	exclude_groups: 'Groupes exclus',
	apps: 'Applications',
	condition: 'Condition',
	networks: 'Réseaux nommés',
	action: 'Action',
	state: 'État',
	company: 'Société',
	office: 'Bureau',
	city: 'Ville',
	country: 'Pays',
	employee_type: 'Type d’employé',
	group_id: 'Groupe',
	conditions: 'Conditions',
	match: 'Combinaison'
};
const fieldCodes: Record<string, string> = {
	out_of_range: 'valeur hors limites',
	required: 'obligatoire',
	invalid: 'invalide',
	taken: 'déjà utilisé',
	required_for_slo: 'le certificat de l’application est nécessaire pour la déconnexion unique (ses messages sont signés)',
	required_for_encryption: 'le certificat de l’application est nécessaire pour chiffrer les assertions',
	required_for_signed_requests: 'le certificat de l’application est nécessaire pour vérifier ses demandes signées',
	rsa_required: 'le chiffrement demande un certificat RSA',
	not_found: 'introuvable',
	unknown: 'introuvable dans l’annuaire',
	ipv4_only: 'adresse ou réseau IPv4 attendu (FreeRADIUS n’écoute qu’en IPv4)',
	empty: 'aucune ligne valide (format : prenom;nom;ou)',
	too_many_rows: 'trop de lignes (500 au plus)',
	cname_conflict: 'un alias (CNAME) ne peut pas coexister avec un autre enregistrement de même nom',
	internal: 'nom interne : une autorité publique ne peut pas le valider (la console garde son certificat interne pour ces noms)',
	too_long: 'trop long',
	too_many: 'trop d’éléments',
	mail_required: 'une adresse e-mail principale est nécessaire',
	cname_apex: 'un alias (CNAME) est impossible à la racine de la zone',
	not_allowed: 'non applicable à ce type',
	unknown_scope: 'portée inconnue',
	allowed_groups_required: 'choisissez d’abord des groupes autorisés',
	no_users: 'pas d’utilisateurs pour un compte de service',
	low_contrast: 'trop claire : le texte blanc des boutons ne serait pas lisible (contraste 4,5:1 au moins)',
	invalid_url: 'adresse https:// ou mailto: attendue',
	https_required: 'adresse https:// attendue (http:// seulement sur cette machine)',
	required_again: 'à saisir de nouveau : l’adresse de l’API a changé',
	too_large: 'image trop lourde (logo 256 Ko, fond 2 Mo au plus)',
	unsupported_type: 'format non pris en charge (PNG, JPEG, WebP ; SVG pour le logo)',
	unsafe_svg: 'SVG refusé : scripts, liens externes et contenus actifs sont interdits',
	options: 'options (from=, command=…) non acceptées : collez la clé seule et indiquez les adresses dans le champ prévu',
	multiple: 'une seule clé à la fois',
	certificate: 'c’est un certificat, pas une clé : enregistrez la clé publique (fichier .pub sans -cert)',
	type: 'type refusé (ed25519, ECDSA, clés FIDO sk-…, RSA de 2048 bits ou plus ; pas de DSA)',
	too_short: 'clé RSA trop courte (2048 bits au moins ; préférez ed25519)',
	post_quantum: 'clé post-quantique (ssh-mldsa…) pas encore acceptée : créez une clé avec ssh-keygen -t ed25519',
	negations_only: 'il faut au moins une adresse autorisée (une exclusion « ! » seule n’autorise rien)',
	unsupported: 'nom de groupe non pris en charge (lettres, chiffres, espaces et . _ - seulement)',
	shared_mailbox: 'une boîte partagée ne peut pas en ouvrir une autre',
	duplicate: 'en double',
	builtin: 'groupe intégré de l’annuaire : ses membres ne peuvent pas être gérés par une règle',
	privileged: 'groupe d’administration, ou membre d’un tel groupe : ses membres s’ajoutent seulement à la main',
	overlap: 'un même groupe ne peut pas être à la fois concerné et exclu',
	exists:
		'un ordinateur de ce nom existe déjà sans avoir été créé par LibreDS, ou le nom de service appartient à un autre compte de l’annuaire'
};

// Field-level validation details, in French; empty when there are none.
// lists gives the values sent for list fields, whose errors are reported
// per item ("aliases.2"): the item is then named by its value.
export function fieldErrors(err: unknown, lists: Record<string, string[]> = {}): string {
	if (!(err instanceof ApiError) || err.code !== 'validation_failed') return '';
	const fields = (err.details?.fields ?? {}) as Record<string, string>;
	return Object.entries(fields)
		.map(([f, c]) => {
			const [base, i] = f.split('.');
			const label = fieldLabels[base] ?? base;
			const item = i !== undefined && lists[base]?.[Number(i)] !== undefined ? ` « ${lists[base][Number(i)].trim()} »` : '';
			return `${label}${item} : ${fieldCodes[c] ?? c}`;
		})
		.join(' · ');
}

// Import line errors ("given_name:required", "ou_not_found", or a message).
export function importError(e: string): string {
	if (e === 'ou_not_found') return 'Unité d’organisation introuvable';
	const [f, c] = e.split(':');
	if (c && fieldLabels[f]) return `${fieldLabels[f]} : ${fieldCodes[c] ?? c}`;
	return e;
}

// Error text for the directory pages: field details when there are some.
export const dirErrorText = (err: unknown, lists: Record<string, string[]> = {}) => fieldErrors(err, lists) || errorMessage(err);

// Aliases typed one per line (or separated by commas or spaces).
export const parseAliases = (text: string) =>
	text
		.split(/[\s,;]+/)
		.map((a) => a.trim())
		.filter(Boolean);

// Whether two alias lists differ, case and order aside.
export const aliasesDiffer = (a: string[], b: string[]) => {
	const norm = (l: string[]) => [...new Set(l.map((x) => x.toLowerCase()))].sort().join('\n');
	return norm(a) !== norm(b);
};
