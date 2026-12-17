// Branding of the sign-in pages, Mon espace and the console: loaded once,
// kept in localStorage so that the next visit shows it at once.
import { api, type Branding } from '#lib/api.ts';

const storeKey = 'libreds.branding';

export const empty: Branding = {
	display_name: '',
	primary_color: '',
	background_color: '',
	welcome_text: '',
	help_text: '',
	footer: '',
	links: []
};

export const branding = $state<{ value: Branding }>({ value: cached() });

function cached(): Branding {
	try {
		const raw = typeof localStorage === 'undefined' ? null : localStorage.getItem(storeKey);
		return raw ? { ...empty, ...JSON.parse(raw) } : empty;
	} catch {
		return empty;
	}
}

/** Colour channels of "#rrggbb", or null. */
function rgb(c: string): [number, number, number] | null {
	const m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(c);
	return m ? [parseInt(m[1], 16), parseInt(m[2], 16), parseInt(m[3], 16)] : null;
}

/** WCAG contrast ratio of a colour against white. */
export function contrastWithWhite(c: string): number {
	const v = rgb(c);
	if (!v) return 0;
	const lin = (x: number) => {
		const s = x / 255;
		return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
	};
	const l = 0.2126 * lin(v[0]) + 0.7152 * lin(v[1]) + 0.0722 * lin(v[2]);
	return 1.05 / (l + 0.05);
}

/** Applies the colours and the background through CSS variables. */
export function apply(b: Branding) {
	if (typeof document === 'undefined') return;
	const st = document.documentElement.style;
	const set = (k: string, v: string) => (v ? st.setProperty(k, v) : st.removeProperty(k));
	const p = rgb(b.primary_color) ? b.primary_color : '';
	set('--primary', p);
	set('--primary-hover', p && `color-mix(in srgb, ${p} 85%, black)`);
	set('--link', p);
	set('--accent-bg', p && `color-mix(in srgb, ${p} 10%, white)`);
	set('--auth-bg', rgb(b.background_color) ? b.background_color : '');
	set('--auth-bg-image', b.background_url ? `url("${b.background_url}")` : '');
}

apply(branding.value);

let loading: Promise<void> | null = null;

/** Loads the branding from the server (once, or again with force). */
export function loadBranding(force = false): Promise<void> {
	if (loading && !force) return loading;
	loading = api<Branding>('GET', '/branding')
		.then((b) => setBranding(b))
		.catch(() => {
			// Offline or older server: keep what we have.
		});
	return loading;
}

export function setBranding(b: Branding) {
	branding.value = { ...empty, ...b };
	apply(branding.value);
	try {
		localStorage.setItem(storeKey, JSON.stringify(branding.value));
	} catch {
		// Private browsing.
	}
}
