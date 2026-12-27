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

	type Step = 'loading' | 'disabled' | 'fatal' | 'credentials' | 'mfa' | 'password' | 'enroll' | 'codes' | 'redirect' | 'card';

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
		typed = password = code = '';
		error = '';
		step = 'credentials';
	}

	const titles: Record<Step, string> = {
		loading: 'Connexion',
		disabled: 'Connexion',
		fatal: 'Connexion impossible',
		credentials: 'Connexion',
		mfa: 'Vérification en deux étapes',
		password: 'Nouveau mot de passe',
		enroll: 'Double authentification',
		codes: 'Codes de secours',
		redirect: 'Connexion',
		card: 'Carte à puce exigée'
	};
	const passwordValid = $derived((typed !== '' || current !== '') && next !== '' && next === confirmPwd);
</script>

<svelte:head><title>{app ? `Connexion à ${app.name}` : 'Connexion'} — {status.organization || 'LibreDS'}</title></svelte:head>

<div class="auth-wrap">
	<div class="card auth-card" class:wide={step === 'enroll' || step === 'codes'}>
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
				{#if status.kerberos || status.certificate_port}
					<div class="muted small" style="text-align: center">ou</div>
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
			</form>
		{:else if step === 'mfa'}
			<form class="stack" onsubmit={verify}>
				{#if info}<div class="alert info">{info}</div>{/if}
				<p class="muted" style="margin: 0">Saisissez le code de votre application d’authentification, ou un code de secours.</p>
				<CodeInput bind:value={code} recovery autofocus disabled={busy} label="Code de vérification" />
				{#if error}<div class="alert error" role="alert">{error}</div>{/if}
				<button type="submit" class="btnp" disabled={busy}>Valider</button>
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
			<p style="margin: 0">Votre organisation exige une double authentification. Configurez votre application maintenant.</p>
			<TotpSetup onconfirmed={enrolled} oncancel={cancel} />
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
			<button type="button" class="btnp" disabled={!kept} onclick={() => proceed(stageAfterCodes)}>Continuer</button>
		{/if}
	</div>
	<BrandFooter />
</div>
