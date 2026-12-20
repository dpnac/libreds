import { api, ApiError, lastApiAnswer, setUnauthorizedHandler, type Session } from './api';

// Global sign-in state shared by the layout and pages. expired: the
// session ended while the console was open (the sign-in page says so,
// with the account it was).
export const auth = $state<{ loaded: boolean; setupRequired: boolean; session: Session | null; expired: boolean; expiredUser: string }>({
	loaded: false,
	setupRequired: false,
	session: null,
	expired: false,
	expiredUser: ''
});

// Page to come back to after signing in again, and the account of the
// full session of this tab (kept across a reload).
const returnKey = 'libreds:return';
const signedKey = 'libreds:signed-in';
// leaving: a sign-out is under way, its 401s are no expiry.
let leaving = false;

// markExpired notes that the session of user ended, and the page to come
// back to; the layout then shows the sign-in page.
function markExpired(user: string): void {
	const here = window.location.pathname + window.location.search + window.location.hash;
	if (!['/', '/login', '/enroll', '/password', '/setup'].includes(window.location.pathname)) sessionStorage.setItem(returnKey, here);
	sessionStorage.removeItem(signedKey);
	auth.expired = true;
	auth.expiredUser = user;
}

// sessionEnded drops a full session the API no longer knows.
export function sessionEnded(): void {
	if (auth.session?.stage !== 'full' || leaving) return;
	markExpired(auth.session.account.username);
	auth.session = null;
}

// arrived forgets the page to come back to, once in the console.
export function arrived(): void {
	sessionStorage.removeItem(returnKey);
}

// forgetSignIn is called before signing out on purpose: the sign-in page
// then says nothing of an expiry.
export function forgetSignIn(): void {
	leaving = true;
	sessionStorage.removeItem(signedKey);
	sessionStorage.removeItem(returnKey);
	auth.expired = false;
	auth.expiredUser = '';
}

// afterSignIn is where to go once signed in: the page the session ended
// on, or the overview. The page is forgotten once reached (arrived).
export function afterSignIn(): string {
	const back = sessionStorage.getItem(returnKey);
	auth.expired = false;
	auth.expiredUser = '';
	return back && back.startsWith('/') && !back.startsWith('//') ? back : '/';
}

// watchSession signs out a console left open past the end of its session
// (idle time or lifetime): the server is asked only once that time has
// passed, so the check itself never keeps an idle session alive. The
// returned function stops it.
export function watchSession(isUserPage: () => boolean): () => void {
	setUnauthorizedHandler(() => {
		if (!isUserPage()) sessionEnded();
	});
	let checking = false;
	const check = async () => {
		const s = auth.session;
		if (!s || s.stage !== 'full' || checking || isUserPage()) return;
		const idleEnd = lastApiAnswer() + s.idle_timeout_seconds * 1000;
		const end = Math.min(Date.parse(s.expires_at) || Infinity, s.idle_timeout_seconds > 0 ? idleEnd : Infinity);
		if (Date.now() < end) return;
		checking = true;
		try {
			await api('GET', '/auth/session');
		} catch {
			// A 401 went through the handler; other errors wait for the next check.
		} finally {
			checking = false;
		}
	};
	const timer = setInterval(check, 15000);
	const onVisible = () => {
		if (document.visibilityState === 'visible') check();
	};
	document.addEventListener('visibilitychange', onVisible);
	return () => {
		clearInterval(timer);
		document.removeEventListener('visibilitychange', onVisible);
		setUnauthorizedHandler(null);
	};
}

export async function refresh(): Promise<void> {
	const setup = await api<{ required: boolean }>('GET', '/setup');
	auth.setupRequired = setup.required;
	if (setup.required) {
		auth.session = null;
	} else {
		try {
			auth.session = await api<Session>('GET', '/auth/session');
			if (auth.session.stage === 'full') {
				sessionStorage.setItem(signedKey, auth.session.account.username);
				leaving = false;
			}
		} catch (e) {
			if (!(e instanceof ApiError) || e.status !== 401) throw e;
			// Signed in earlier in this tab, not signed out: expired.
			const was = sessionStorage.getItem(signedKey);
			if (was !== null) markExpired(was);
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
