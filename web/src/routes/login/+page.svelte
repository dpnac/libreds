<script lang="ts">
	import { goto } from '$app/navigation';
	import { api, type Stage } from '#lib/api.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import { auth, refresh, requiredPath } from '#lib/session.svelte.ts';
	import { branding } from '#lib/branding.svelte.ts';
	import BrandFooter from '#lib/components/BrandFooter.svelte';
	import Logo from '#lib/components/Logo.svelte';

	let username = $state('');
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
		goto(requiredPath() ?? '/', { replaceState: true });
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
			<label class="field">Identifiant<input class="inp" bind:value={username} autocomplete="username" required /></label>
			<label class="field"
				>Mot de passe<input class="inp" type="password" bind:value={password} autocomplete="current-password" required /></label
			>
		{:else}
			<h1 style="font-size: 22px">Vérification en deux étapes</h1>
			<p class="muted" style="margin: 0">Saisissez le code de votre application d’authentification, ou un code de secours.</p>
			<!-- svelte-ignore a11y_autofocus -->
			<label class="field"
				>Code de vérification<input class="inp code" bind:value={code} autocomplete="one-time-code" inputmode="numeric" autofocus required /></label
			>
		{/if}
		{#if error}<div class="alert error" role="alert">{error}</div>{/if}
		<button type="submit" class="btnp" disabled={busy}>{step === 'password' ? 'Se connecter' : 'Vérifier'}</button>
		{#if step === 'mfa'}<button type="button" class="btn" onclick={back}>Retour</button>{/if}
	</form>
	<BrandFooter />
</div>
