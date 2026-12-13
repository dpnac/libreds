// Organisation helpers, mirroring internal/org/org.go.

export interface Organization {
	name: string;
	ad_domain: string;
	mail_domain: string;
	netbios_name: string;
	realm: string;
	login_format: string;
	updated_at: string;
}

export const loginFormats = ['p.nom', 'pnom', 'prenom.nom', 'prenom_nom', 'prenom-nom', 'prenom', 'nom.prenom', 'nom.p', 'nomp'];

export const domainRe = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
export const hostnameRe = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
export const usernameRe = /^[a-z0-9][a-z0-9._-]{1,62}$/;

// Lower case, no accents, a-z and 0-9 only.
export function slug(s: string): string {
	return (s || '')
		.normalize('NFD')
		.replace(/\p{M}/gu, '')
		.toLowerCase()
		.replace(/[^a-z0-9]/g, '');
}

export function formatLogin(format: string, given: string, family: string): string {
	const f = slug(given);
	const l = slug(family);
	if (!f && !l) return '';
	const p = f.charAt(0);
	const m: Record<string, string> = {
		'p.nom': p + '.' + l,
		pnom: p + l,
		'prenom.nom': f + '.' + l,
		prenom_nom: f + '_' + l,
		'prenom-nom': f + '-' + l,
		prenom: f,
		'nom.prenom': l + '.' + f,
		'nom.p': l + '.' + p,
		nomp: l + p
	};
	return m[format] ?? m['p.nom'];
}

export function mailAddress(given: string, family: string, mailDomain: string): string {
	const local = (slug(given) + '.' + slug(family)).replace(/^\.+|\.+$/g, '');
	return local && mailDomain ? `${local}@${mailDomain}` : '';
}

export const realm = (adDomain: string) => adDomain.toUpperCase();

export function netbiosName(adDomain: string): string {
	let label = (adDomain.split('.')[0] || '').toUpperCase();
	if (label.length > 15) label = label.slice(0, 15).replace(/-+$/, '');
	return label;
}

// Accepts IPv4 and IPv6 unicast addresses; the server has the final word.
export function looksLikeIp(s: string): boolean {
	const v4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
	return v4.test(s) || (/^[0-9a-f:]+$/i.test(s) && s.includes(':'));
}
