<script lang="ts">
	// Sign-in of directory users: Mon espace and the applications of the
	// single sign-on (Hydra sends the browser here with a login_challenge,
	// the SAML identity provider with saml=<request>).
	import { goto, replaceState } from '$app/navigation';
	import { page } from '$app/state';
	import { api, ApiError, type SSOStatus, type Stage, type UserSignIn, type UserStage } from '#lib/api.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import { branding } from '#lib/branding.svelte.ts';
	import BrandFooter from '#lib/components/BrandFooter.svelte';
	import Logo from '#lib/components/Logo.svelte';
	import PasswordChecks from '#lib/components/PasswordChecks.svelte';
	import RecoveryCodes from '#lib/components/RecoveryCodes.svelte';
	import TotpSetup from '#lib/components/TotpSetup.svelte';
	import CodeInput from '#lib/components/CodeInput.svelte';
	import { cancelled, getPasskey, passkeysSupported, registerPasskey } from '#lib/webauthn.ts';
	import type { PasskeyOptions } from '#lib/api.ts';

	type Step =
		| 'loading'
		| 'disabled'
		| 'fatal'
		| 'credentials'
		| 'tap'
		| 'mfa'
		| 'password'
		| 'enroll'
		| 'setup'
		| 'setup-done'
		| 'codes'
		| 'redirect'
		| 'card';

	const challenge = page.url.searchParams.get('login_challenge') ?? '';
	const samlRequest = page.url.searchParams.get('saml') ?? '';
	// Page of Mon espace to come back to after the sign-in (local paths only).
	const back = (() => {
		const r = page.url.searchParams.get('retour') ?? '';
		return /^\/compte(\/[a-z-]*)?(\?[A-Za-z0-9=&%-]*)?$/.test(r) ? r : '/compte';
	})();
	let status = $state<SSOStatus>({ enabled: false });
	let app = $state<{ id: string; name: string } | null>(null);
	let step = $state<Step>('loading');
	let error = $state('');
	let info = $state('');
	let busy = $state(false);

	let username = $state('');
	let password = $state('');
	let code = $state('');
	// The password typed at the first step, kept in memory for a forced
	// change so that it is not asked twice.
	let typed = $state('');
	let current = $state('');
	let next = $state('');
	let confirmPwd = $state('');
	let login = $state('');
	let codes = $state<string[]>([]);
	let kept = $state(false);
	let stageAfterCodes = $state<Stage>('full');
	let factors = $state<{ totp: boolean; passkeys: number; console?: boolean }>({ totp: false, passkeys: 0 });

	// Passkeys work only at the SSO address (relying party = its host name).
	const passkeysHere = $derived(
		!!status.passkeys && passkeysSupported() && (!status.passkey_origin || status.passkey_origin === window.location.origin)
	);
	const passkeyElsewhere = $derived(!!status.passkeys && !!status.passkey_origin && status.passkey_origin !== window.location.origin);

	// Sign-in with a passkey (no user name: the device offers the
	// passkeys of this address).
	let pkBusy = $state(false);
	async function passkeySignIn() {
		error = '';
		info = '';
		pkBusy = true;
		try {
			const o = await api<PasskeyOptions>('POST', '/sign-in/passkey/options');
			const r = await api<UserStage>('POST', '/sign-in/passkey', await getPasskey(o));
			try {
				login = (await api<UserSignIn>('GET', '/sign-in/session')).login;
			} catch {
				// The stage is enough to go on.
			}
			await proceed(r.stage);
		} catch (e) {
			if (!cancelled(e)) error = errorMessage(e);
		} finally {
			pkBusy = false;
		}
	}

	// Second factor with a passkey.
	function passkeyMFA() {
		run(async () => {
			try {
				const o = await api<PasskeyOptions>('POST', '/sign-in/mfa/passkey/options');
				const r = await api<UserStage>('POST', '/sign-in/mfa/passkey', await getPasskey(o));
				await proceed(r.stage);
			} catch (e) {
				if (!cancelled(e)) throw e;
			}
		});
	}

	// Temporary access pass: the user name and the code given by an
	// administrator, then only a passkey or an authenticator app to set up.
	let tapCode = $state('');
	function tapSignIn(e: SubmitEvent) {
		e.preventDefault();
		run(async () => {
			const r = await api<UserStage>('POST', '/sign-in/temporary-access-pass', { username, code: tapCode });
			tapCode = '';
			login = username;
			await proceed(r.stage);
		});
	}

	// Registering a passkey (stages enroll and setup).
	let pkName = $state(defaultPasskeyName());
	function defaultPasskeyName(): string {
		if (typeof navigator === 'undefined') return 'Passkey';
		const ua = navigator.userAgent;
		if (/iPhone|iPad/.test(ua)) return 'iPhone ou iPad';
		if (/Android/.test(ua)) return 'Téléphone Android';
		if (/Mac OS X/.test(ua)) return 'Mac';
		if (/Windows/.test(ua)) return 'PC Windows';
		if (/Linux/.test(ua)) return 'Ordinateur Linux';
		return 'Passkey';
	}
	let setupTotp = $state(false);
	function addPasskey() {
		run(async () => {
			try {
				const r = await registerPasskey(pkName.trim() || 'Passkey');
				if (r.stage === 'setup') {
					factors = { ...factors, passkeys: factors.passkeys + 1 };
					step = 'setup-done';
				} else await proceed(r.stage as Stage);
			} catch (e) {
				if (!cancelled(e)) throw e;
			}
		});
	}
	function setupConfirmed(r: { recovery_codes: string[]; stage: string }) {
		setupTotp = false;
		factors = { ...factors, totp: true };
		if (r.recovery_codes?.length) enrolled(r);
		else step = 'setup-done';
	}
	// End of the temporary access: the session closes, the user signs in
	// with what was just set up.
	async function finishSetup() {
		await api('POST', '/sign-in/sign-out').catch(() => {});
		step = 'credentials';
		info = factors.passkeys > 0 ? 'Connectez-vous maintenant avec votre passkey.' : 'Connectez-vous maintenant avec votre mot de passe et votre application.';
	}

	$effect(() => {
		start();
	});

	// Smart card: a navigation to the certificate listener (another port
	// of this name, which asks the browser for the card's certificate); it
	// comes back here signed in, or with cert_error.
	const certError = page.url.searchParams.get('cert_error') ?? '';
	function hereWithout(name: string): string {
		const u = new URL(page.url.href);
		u.searchParams.delete(name);
		return u.pathname + u.search;
	}
	let certBusy = $state(false);
	function smartcard() {
		if (!status.certificate_port) return;
		certBusy = true;
		const q = new URLSearchParams({ origin: window.location.origin, next: hereWithout('cert_error') });
		window.location.assign(`https://${window.location.hostname}:${status.certificate_port}/api/v1/sign-in/certificate?${q}`);
	}

	// Kerberos: after a first success (explicit button), later visits try
	// it at once. A refusal brings back the form and forgets the choice.
	const krbKey = 'libreds.kerberos';
	let krbBusy = $state(false);
	function krbRemembered(): boolean {
		try {
			return localStorage.getItem(krbKey) === '1';
		} catch {
			return false;
		}
	}
	function krbRemember(on: boolean) {
		try {
			if (on) localStorage.setItem(krbKey, '1');
			else localStorage.removeItem(krbKey);
		} catch {
			// Private browsing: nothing kept.
		}
	}
	async function kerberos(auto: boolean) {
		error = '';
		info = '';
		krbBusy = true;
		const ctl = new AbortController();
		const timer = setTimeout(() => ctl.abort(), 8000);
		try {
			// The browser answers the Negotiate challenge itself, with the
			// ticket of the session opened on the computer.
			const res = await fetch('/api/v1/sign-in/kerberos', { method: 'POST', credentials: 'same-origin', signal: ctl.signal });
			const data = await res.json().catch(() => ({}));
			if (!res.ok) {
				const e = (data as { error?: { code?: string; message?: string } }).error ?? {};
				throw new ApiError(res.status, e.code ?? 'internal', e.message ?? res.statusText);
			}
			krbRemember(true);
			try {
				login = (await api<UserSignIn>('GET', '/sign-in/session')).login;
			} catch {
				// The stage is enough to go on.
			}
			await proceed((data as UserStage).stage);
		} catch (e) {
			// Timeout (no answer to the challenge) or refusal: back to the
			// form; anything else (disabled account…) is an error.
			const aborted = e instanceof DOMException && e.name === 'AbortError';
			const code = e instanceof ApiError ? e.code : '';
			if (aborted || code === 'negotiate' || code === 'kerberos_failed' || code === 'kerberos_disabled') {
				krbRemember(false);
				if (!auto) info = errorMessage(aborted ? new ApiError(401, 'negotiate', '') : e);
			} else {
				error = errorMessage(e);
			}
			step = 'credentials';
		} finally {
			clearTimeout(timer);
			krbBusy = false;
		}
	}

	async function start() {
		try {
			status = await api<SSOStatus>('GET', '/sign-in');
		} catch (e) {
			fail(e);
			return;
		}
		if (!status.enabled) {
			step = 'disabled';
			return;
		}
		if (challenge) {
			try {
				app = (await api<{ app: { id: string; name: string } }>('GET', '/sign-in/login?login_challenge=' + encodeURIComponent(challenge))).app;
			} catch (e) {
				fail(e);
				return;
			}
		} else if (samlRequest) {
			try {
				app = (await api<{ app: { id: string; name: string } }>('GET', '/sign-in/saml?request=' + encodeURIComponent(samlRequest))).app;
			} catch (e) {
				fail(e);
				return;
			}
		}
		if (certError) {
			// Shown once: a reload does not bring it back.
			error = errorMessage(new ApiError(401, certError, ''));
			replaceState(hereWithout('cert_error'), page.state);
		}
		try {
			const s = await api<UserSignIn>('GET', '/sign-in/session');
			login = s.login;
			await proceed(s.stage);
		} catch (e) {
			if (e instanceof ApiError && e.status === 401) {
				if (status.kerberos && krbRemembered() && !certError) {
					step = 'loading';
					await kerberos(true);
				} else step = 'credentials';
			} else fail(e);
		}
	}

	function fail(e: unknown) {
		error = errorMessage(e);
		step = 'fatal';
	}

	async function proceed(stage: Stage) {
		error = '';
		if (stage === 'mfa' || stage === 'setup') {
			try {
				const f = (await api<UserSignIn>('GET', '/sign-in/session')).factors;
				if (f) factors = f;
			} catch {
				// Offer the code at least.
			}
		}
		if (stage !== 'full') {
			step = stage;
			return;
		}
		if (!challenge && !samlRequest) {
			goto(back, { replaceState: true });
			return;
		}
		step = 'redirect';
		try {
			const r = challenge
				? await api<{ redirect_to: string }>('POST', '/sign-in/login', { challenge })
				: await api<{ redirect_to: string }>('POST', '/sign-in/saml', { request: samlRequest });
			window.location.assign(r.redirect_to);
		} catch (e) {
			// The application asks to sign in again (prompt=login, max_age):
			// the password is asked, the new session replaces this one.
			if (e instanceof ApiError && e.code === 'reauth_required') {
				username = login;
				info = errorMessage(e);
				step = 'credentials';
				return;
			}
			// Conditional access: a second factor first (the session went
			// back to that stage; once done, the request is answered again),
			// or a smart card sign-in.
			if (e instanceof ApiError && e.code === 'step_up_required') {
				const st = e.details?.stage;
				step = st === 'mfa' || st === 'enroll' ? st : 'credentials';
				info = errorMessage(e);
				return;
			}
			if (e instanceof ApiError && e.code === 'certificate_required') {
				info = errorMessage(e);
				step = 'card';
				return;
			}
			fail(e);
		}
	}

	async function run(fn: () => Promise<void>) {
		error = '';
		info = '';
		busy = true;
		try {
			await fn();
		} catch (e) {
			error = errorMessage(e);
			// A conditional access rule ended the pending sign-in.
			if (e instanceof ApiError && (e.code === 'conditional_access_blocked' || e.code === 'certificate_required') && step !== 'credentials') step = 'credentials';
		} finally {
			busy = false;
		}
	}

	function signIn(e: SubmitEvent) {
		e.preventDefault();
		run(async () => {
			const r = await api<UserStage>('POST', '/sign-in', { username, password });
			typed = password;
			password = '';
			login = username;
			await proceed(r.stage);
		});
	}

	function verify(e: SubmitEvent) {
		e.preventDefault();
		run(async () => {
			try {
				const r = await api<UserStage>('POST', '/sign-in/mfa', { code });
				await proceed(r.stage);
			} catch (err) {
				code = '';
				// Too many wrong codes end the pending sign-in.
				if (err instanceof ApiError && err.status === 401 && (err.code === 'unauthorized' || err.code === 'too_many_codes'))
					step = 'credentials';
				throw err;
			}
		});
	}

	function changePassword(e: SubmitEvent) {
		e.preventDefault();
		run(async () => {
			const r = await api<UserStage>('POST', '/sign-in/password', { current_password: typed || current, new_password: next });
			typed = current = next = confirmPwd = '';
			await proceed(r.stage);
		});
	}

	function enrolled(r: { recovery_codes: string[]; stage: string }) {
		codes = r.recovery_codes;
		stageAfterCodes = r.stage as Stage;
		kept = false;
		step = 'codes';
	}

	async function cancel() {
		await api('POST', '/sign-in/sign-out').catch(() => {});
		typed = password = code = tapCode = '';
		error = '';
		step = 'credentials';
	}

	const titles: Record<Step, string> = {
		loading: 'Connexion',
		disabled: 'Connexion',
		fatal: 'Connexion impossible',
		credentials: 'Connexion',
		tap: 'Passe d’accès temporaire',
		mfa: 'Vérification en deux étapes',
		password: 'Nouveau mot de passe',
		enroll: 'Double authentification',
		setup: 'Configurer votre connexion',
		'setup-done': 'Connexion configurée',
		codes: 'Codes de secours',
		redirect: 'Connexion',
		card: 'Carte à puce exigée'
	};
	const passwordValid = $derived((typed !== '' || current !== '') && next !== '' && next === confirmPwd);
</script>

{#snippet passkeyForm()}
	<div class="stack pk">
		<label class="field">Nom de la passkey<input class="inp" bind:value={pkName} maxlength="64" required /></label>
		<p class="muted small" style="margin: 0">
			Une passkey remplace le mot de passe et le code : votre appareil la déverrouille par empreinte, visage ou code PIN.
		</p>
		{#if error}<div class="alert error" role="alert">{error}</div>{/if}
		<button type="button" class="btnp" disabled={busy || !pkName.trim()} onclick={addPasskey} aria-busy={busy}>Créer une passkey</button>
	</div>
{/snippet}

<svelte:head><title>{app ? `Connexion à ${app.name}` : 'Connexion'} — {status.organization || 'LibreDS'}</title></svelte:head>

<div class="auth-wrap">
	<div class="card auth-card" class:wide={step === 'enroll' || step === 'codes' || (step === 'setup' && setupTotp)}>
		<Logo />
		<div>
			{#if status.organization}<div class="muted small">{status.organization}{status.domain ? ` · ${status.domain}` : ''}</div>{/if}
			<h1 style="font-size: 22px; margin: 2px 0 0">{titles[step]}</h1>
			{#if app && step !== 'fatal'}<p class="muted" style="margin: 6px 0 0">pour accéder à <b>{app.name}</b></p>{/if}
		</div>

		{#if step === 'loading' || step === 'redirect'}
			<p class="muted" aria-busy="true" style="margin: 0">{step === 'redirect' ? 'Redirection vers l’application…' : 'Chargement…'}</p>
		{:else if step === 'disabled'}
			<div class="alert info">L’authentification unique n’est pas activée sur ce serveur. Contactez votre administrateur.</div>
		{:else if step === 'fatal'}
			<div class="alert error" role="alert">{error}</div>
			{#if !challenge && !samlRequest}<button type="button" class="btn" onclick={() => window.location.reload()}>Réessayer</button>{/if}
		{:else if step === 'credentials'}
			<form class="stack" onsubmit={signIn}>
				{#if branding.value.welcome_text}<p class="welcome">{branding.value.welcome_text}</p>{/if}
				<label class="field"
					>Identifiant<input class="inp" bind:value={username} autocomplete="username" required placeholder="identifiant ou adresse e-mail" /></label
				>
				<label class="field">Mot de passe<input class="inp" type="password" bind:value={password} autocomplete="current-password" required /></label>
				{#if info}<div class="alert {status.kerberos ? 'info' : 'ok'}">{info}</div>{/if}
				{#if error}<div class="alert error" role="alert">{error}</div>{/if}
				<button type="submit" class="btnp" disabled={busy || krbBusy}>Se connecter</button>
				{#if status.kerberos || status.certificate_port || passkeysHere}
					<div class="muted small" style="text-align: center">ou</div>
				{/if}
				{#if passkeysHere}
					<button type="button" class="btn" disabled={busy || krbBusy || pkBusy} onclick={passkeySignIn} aria-busy={pkBusy}
						>{pkBusy ? 'Connexion…' : 'Se connecter avec une passkey'}</button
					>
				{/if}
				{#if status.certificate_port}
					<button type="button" class="btn" disabled={busy || krbBusy || certBusy} onclick={smartcard} aria-busy={certBusy}
						>{certBusy ? 'Connexion…' : 'Se connecter avec une carte à puce'}</button
					>
				{/if}
				{#if status.kerberos}
					<button type="button" class="btn" disabled={busy || krbBusy} onclick={() => kerberos(false)} aria-busy={krbBusy}
						>{krbBusy ? 'Connexion…' : 'Utiliser la session de cet ordinateur'}</button
					>
					<p class="muted small" style="margin: 0">Pour un ordinateur du domaine : votre session Windows ou Linux vous connecte sans mot de passe.</p>
				{/if}
				<p class="muted small welcome">{branding.value.help_text || 'Mot de passe oublié ? Contactez votre administrateur.'}</p>
				<button type="button" class="linkbtn small" onclick={() => ((step = 'tap'), (error = ''), (info = ''))}
					>J’ai un passe d’accès temporaire</button
				>
			</form>
		{:else if step === 'tap'}
			<form class="stack" onsubmit={tapSignIn}>
				<p class="muted" style="margin: 0">
					Votre administrateur vous a donné un code à usage unique pour configurer votre connexion (passkey ou application
					d’authentification), sans mot de passe.
				</p>
				<label class="field"
					>Identifiant<input class="inp" bind:value={username} autocomplete="username" required placeholder="identifiant ou adresse e-mail" /></label
				>
				<label class="field"
					>Passe d’accès<input
						class="inp mono"
						bind:value={tapCode}
						autocomplete="one-time-code"
						required
						placeholder="XXXX-XXXX-XXXX-XXXX"
						spellcheck="false"
						autocapitalize="characters"
					/></label
				>
				{#if error}<div class="alert error" role="alert">{error}</div>{/if}
				<button type="submit" class="btnp" disabled={busy}>Continuer</button>
				<button type="button" class="btn" onclick={() => ((step = 'credentials'), (error = ''))}>Retour</button>
			</form>
		{:else if step === 'mfa'}
			<form class="stack" onsubmit={verify}>
				{#if info}<div class="alert info">{info}</div>{/if}
				{#if factors.passkeys > 0 && passkeysHere}
					<button type="button" class={factors.totp || factors.console ? 'btn' : 'btnp'} disabled={busy} onclick={passkeyMFA}
						>Utiliser ma passkey</button
					>
				{/if}
				{#if factors.totp || factors.console || factors.passkeys === 0}
					{#if factors.passkeys > 0 && passkeysHere}<div class="muted small" style="text-align: center">ou</div>{/if}
					<p class="muted" style="margin: 0">Saisissez le code de votre application d’authentification, ou un code de secours.</p>
					<CodeInput bind:value={code} recovery autofocus={!(factors.passkeys > 0 && passkeysHere)} disabled={busy} label="Code de vérification" />
				{:else if passkeyElsewhere}
					<div class="alert info">Vos passkeys fonctionnent sur <b>{status.passkey_origin}</b> : connectez-vous depuis cette adresse.</div>
				{/if}
				{#if error}<div class="alert error" role="alert">{error}</div>{/if}
				{#if factors.totp || factors.console || factors.passkeys === 0}<button type="submit" class="btnp" disabled={busy}>Valider</button>{/if}
				<button type="button" class="btn" onclick={cancel}>Retour</button>
			</form>
		{:else if step === 'password'}
			<form class="stack" onsubmit={changePassword}>
				<p class="muted" style="margin: 0">
					Le mot de passe de <b>{login}</b> a expiré ou est temporaire : choisissez-en un nouveau pour continuer.
				</p>
				{#if !typed}
					<label class="field">Mot de passe actuel<input class="inp" type="password" bind:value={current} autocomplete="current-password" required /></label>
				{/if}
				<label class="field">Nouveau mot de passe<input class="inp" type="password" bind:value={next} autocomplete="new-password" required /></label>
				<label class="field">Confirmation<input class="inp" type="password" bind:value={confirmPwd} autocomplete="new-password" required /></label>
				<PasswordChecks password={next} username={login} confirm={confirmPwd} />
				<p class="muted small" style="margin: 0">Le changement s’applique à l’annuaire : sessions Windows et Linux, messagerie et applications.</p>
				{#if error}<div class="alert error" role="alert">{error}</div>{/if}
				<button type="submit" class="btnp" disabled={!passwordValid || busy}>Changer le mot de passe</button>
				<button type="button" class="btn" onclick={cancel}>Annuler</button>
			</form>
		{:else if step === 'enroll'}
			{#if info}<div class="alert info">{info}</div>{/if}
			<p style="margin: 0">Votre organisation exige une double authentification. Configurez-la maintenant.</p>
			{#if passkeysHere && !setupTotp}
				{@render passkeyForm()}
				<button type="button" class="linkbtn small" onclick={() => (setupTotp = true)}>Utiliser plutôt une application d’authentification</button>
				<button type="button" class="btn" onclick={cancel}>Annuler</button>
			{:else}
				<TotpSetup onconfirmed={enrolled} oncancel={cancel} />
			{/if}
		{:else if step === 'setup'}
			<p style="margin: 0">
				Bienvenue <b>{login}</b>. Ce passe d’accès sert seulement à configurer votre connexion : ajoutez une passkey (cet appareil,
				votre téléphone ou une clé de sécurité) ou une application d’authentification.
			</p>
			{#if setupTotp}
				<TotpSetup onconfirmed={setupConfirmed} oncancel={() => (setupTotp = false)} />
			{:else}
				{#if passkeysHere}
					{@render passkeyForm()}
				{:else if passkeyElsewhere}
					<div class="alert info">Les passkeys s’enregistrent sur <b>{status.passkey_origin}</b>.</div>
				{/if}
				<button type="button" class={passkeysHere ? 'btn' : 'btnp'} onclick={() => (setupTotp = true)}>Configurer une application d’authentification</button>
				<button type="button" class="btn" onclick={cancel}>Annuler</button>
			{/if}
		{:else if step === 'setup-done'}
			<div class="alert ok">
				{factors.passkeys > 0 ? 'Votre passkey est enregistrée.' : 'Votre application d’authentification est configurée.'}
				Le passe d’accès est maintenant utilisé.
			</div>
			<button type="button" class="btnp" onclick={finishSetup}>Me connecter</button>
			{#if passkeysHere}
				<button type="button" class="btn" onclick={() => (step = 'setup')}>Ajouter une autre passkey ou une application</button>
			{/if}
		{:else if step === 'card'}
			<div class="alert info">{info}</div>
			{#if status.certificate_port}
				<button type="button" class="btnp" disabled={certBusy} onclick={smartcard} aria-busy={certBusy}
					>{certBusy ? 'Connexion…' : 'Se connecter avec une carte à puce'}</button
				>
			{:else}
				<p class="muted small" style="margin: 0">La connexion par carte à puce n’est pas disponible sur ce serveur : contactez votre administrateur.</p>
			{/if}
			<button type="button" class="btn" onclick={cancel}>Retour</button>
		{:else if step === 'codes'}
			<RecoveryCodes {codes} username={login} />
			<label class="row small"><input type="checkbox" bind:checked={kept} /> J’ai conservé mes codes de secours</label>
			<button
				type="button"
				class="btnp"
				disabled={!kept}
				onclick={() => (stageAfterCodes === 'setup' ? (step = 'setup-done') : proceed(stageAfterCodes))}>Continuer</button
			>
		{/if}
	</div>
	<BrandFooter />
</div>

<style>
	.linkbtn { background: none; border: 0; color: var(--primary); cursor: pointer; padding: 0; text-align: center; }
	.linkbtn:hover { text-decoration: underline; }
	.mono { font-family: ui-monospace, monospace; letter-spacing: 0.06em; }
</style>
