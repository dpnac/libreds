// WebAuthn in the browser: the API sends the options as JSON with binary
// values in base64url and expects the credential back in the same form.
import { api, type PasskeyOptions } from './api.ts';

function fromB64url(s: string): ArrayBuffer {
	const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
	const out = new Uint8Array(b.length);
	for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
	return out.buffer;
}

function toB64url(buf: ArrayBuffer | null | undefined): string | undefined {
	if (!buf) return undefined;
	const bytes = new Uint8Array(buf);
	let s = '';
	for (const b of bytes) s += String.fromCharCode(b);
	return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

type Descriptor = { id: string; type: string; transports?: string[] };

function descriptors(list: unknown): PublicKeyCredentialDescriptor[] | undefined {
	if (!Array.isArray(list)) return undefined;
	return (list as Descriptor[]).map((d) => ({ ...d, id: fromB64url(d.id) }) as PublicKeyCredentialDescriptor);
}

/** Passkeys can be used in this browser. */
export function passkeysSupported(): boolean {
	return typeof window !== 'undefined' && !!window.PublicKeyCredential && !!navigator.credentials;
}

/** The browser refused or the user cancelled (not an error to show as such). */
export function cancelled(e: unknown): boolean {
	return e instanceof DOMException && (e.name === 'NotAllowedError' || e.name === 'AbortError');
}

function credentialJSON(c: PublicKeyCredential): Record<string, unknown> {
	const r = c.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse;
	const response: Record<string, unknown> = { clientDataJSON: toB64url(r.clientDataJSON) };
	if ('attestationObject' in r && r.attestationObject) {
		response.attestationObject = toB64url(r.attestationObject);
		if (typeof r.getTransports === 'function') response.transports = r.getTransports();
	}
	if ('authenticatorData' in r && r.authenticatorData) {
		response.authenticatorData = toB64url(r.authenticatorData);
		response.signature = toB64url(r.signature);
		response.userHandle = toB64url(r.userHandle);
	}
	return {
		id: c.id,
		rawId: toB64url(c.rawId),
		type: c.type,
		authenticatorAttachment: c.authenticatorAttachment ?? undefined,
		clientExtensionResults: c.getClientExtensionResults(),
		response
	};
}

/** Creates a passkey with the options of the API; returns the body to send back. */
export async function createPasskey(o: PasskeyOptions): Promise<{ ceremony: string; credential: Record<string, unknown> }> {
	const pk = o.options.publicKey as Record<string, unknown> & { user: { id: string }; challenge: string };
	const publicKey = {
		...pk,
		challenge: fromB64url(pk.challenge),
		user: { ...pk.user, id: fromB64url(pk.user.id) },
		excludeCredentials: descriptors(pk.excludeCredentials)
	} as unknown as PublicKeyCredentialCreationOptions;
	const c = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
	if (!c) throw new DOMException('No credential', 'NotAllowedError');
	return { ceremony: o.ceremony, credential: credentialJSON(c) };
}

/** Uses a passkey with the options of the API; returns the body to send back. */
export async function getPasskey(o: PasskeyOptions): Promise<{ ceremony: string; credential: Record<string, unknown> }> {
	const pk = o.options.publicKey as Record<string, unknown> & { challenge: string };
	const publicKey = {
		...pk,
		challenge: fromB64url(pk.challenge),
		allowCredentials: descriptors(pk.allowCredentials)
	} as unknown as PublicKeyCredentialRequestOptions;
	const c = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
	if (!c) throw new DOMException('No credential', 'NotAllowedError');
	return { ceremony: o.ceremony, credential: credentialJSON(c) };
}

/** Registers a passkey of the signed-in user (sign-in stages or Mon espace). */
export async function registerPasskey(name: string, currentCode = ''): Promise<{ stage: string; expires_at: string }> {
	const o = await api<PasskeyOptions>('POST', '/sign-in/passkeys/options', currentCode ? { current_code: currentCode } : undefined);
	const answer = await createPasskey(o);
	return api('POST', '/sign-in/passkeys', { ...answer, name });
}
