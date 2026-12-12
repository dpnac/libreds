import { api, ApiError, type Session } from './api';

// Global sign-in state shared by the layout and pages.
export const auth = $state<{ loaded: boolean; setupRequired: boolean; session: Session | null }>({
	loaded: false,
	setupRequired: false,
	session: null
});

export async function refresh(): Promise<void> {
	const setup = await api<{ required: boolean }>('GET', '/setup');
	auth.setupRequired = setup.required;
	if (setup.required) {
		auth.session = null;
	} else {
		try {
			auth.session = await api<Session>('GET', '/auth/session');
		} catch (e) {
			if (!(e instanceof ApiError) || e.status !== 401) throw e;
			auth.session = null;
		}
	}
	auth.loaded = true;
}

// Where the user must be, given the sign-in state (null: anywhere in the console).
export function requiredPath(): string | null {
	if (auth.setupRequired) return '/setup';
	const s = auth.session;
	if (!s || s.stage === 'mfa') return '/login';
	if (s.stage === 'enroll') return '/enroll';
	if (s.stage === 'password') return '/password';
	return null;
}

export function can(perm: string): boolean {
	const perms = auth.session?.permissions ?? [];
	return perms.some((g) => g === '*' || g === perm || (g.endsWith('.*') && perm.startsWith(g.slice(0, -1))));
}
