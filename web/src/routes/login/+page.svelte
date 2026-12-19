<script lang="ts">
	import { goto } from '$app/navigation';
	import { api, type Stage } from '#lib/api.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import { afterSignIn, auth, forgetSignIn, refresh, requiredPath } from '#lib/session.svelte.ts';
	import { branding } from '#lib/branding.svelte.ts';
	import BrandFooter from '#lib/components/BrandFooter.svelte';
	import Logo from '#lib/components/Logo.svelte';
	import CodeInput from '#lib/components/CodeInput.svelte';

	let username = $state(auth.expiredUser);
	let password = $state('');
	let code = $state('');
	let error = $state('');
	let busy = $state(false);
	// A session waiting for its second factor resumes at the code step.
	let step = $state<'password' | 'mfa'>(auth.session?.stage === 'mfa' ? 'mfa' : 'password');

	async function next(stage: Stage) {
		if (stage === 'mfa') {
			step = 'mfa';
			return;
		}
		await refresh();
		goto(requiredPath() ?? afterSignIn(), { replaceState: true });
	}

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		busy = true;
		try {
			if (step === 'password') {
				const r = await api<{ stage: Stage }>('POST', '/auth/login', { username, password });
				password = '';
				await next(r.stage);
			} else {
				const r = await api<{ stage: Stage }>('POST', '/auth/mfa', { code });
				await next(r.stage);
			}
		} catch (err) {
			error = errorMessage(err);
			code = '';
			// Too many wrong codes end the pending sign-in.
			if (step === 'mfa') {
				await refresh();
				if (!auth.session) step = 'password';
			}
		} finally {
			busy = false;
		}
	}

	async function back() {
		forgetSignIn();
		await api('POST', '/auth/logout').catch(() => {});
		await refresh();
		step = 'password';
		error = '';
	}
</script>

<svelte:head><title>Connexion — LibreDS</title></svelte:head>

<div class="auth-wrap">
	<form class="card auth-card" onsubmit={submit}>
		<Logo />
		{#if step === 'password'}
			<h1 style="font-size: 22px">Connexion à la console</h1>
			{#if branding.value.welcome_text}<p class="welcome muted">{branding.value.welcome_text}</p>{/if}
			{#if auth.expired}
				<div class="alert info" role="status">
					Votre session a expiré (inactivité ou durée maximale atteinte). Reconnectez-vous : vous reviendrez à la page où vous étiez.
				</div>
			{/if}
			<label class="field">Identifiant<input class="inp" bind:value={username} autocomplete="username" required /></label>
			<label class="field"
				>Mot de passe<input class="inp" type="password" bind:value={password} autocomplete="current-password" required /></label
			>
		{:else}
			<h1 style="font-size: 22px">Vérification en deux étapes</h1>
			<p class="muted" style="margin: 0">Saisissez le code de votre application d’authentification, ou un code de secours.</p>
			<CodeInput bind:value={code} recovery autofocus disabled={busy} label="Code de vérification" />
		{/if}
		{#if error}<div class="alert error" role="alert">{error}</div>{/if}
		<button type="submit" class="btnp" disabled={busy}>{step === 'password' ? 'Se connecter' : 'Vérifier'}</button>
		{#if step === 'mfa'}<button type="button" class="btn" onclick={back}>Retour</button>{/if}
	</form>
	<BrandFooter />
</div>
