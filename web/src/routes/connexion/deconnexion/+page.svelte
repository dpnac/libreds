<script lang="ts">
	// Logout requested by an application: ends the single sign-on session
	// and goes back where the application asked.
	import { page } from '$app/state';
	import { api } from '#lib/api.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import BrandFooter from '#lib/components/BrandFooter.svelte';
	import Logo from '#lib/components/Logo.svelte';

	let error = $state('');

	$effect(() => {
		const challenge = page.url.searchParams.get('logout_challenge') ?? '';
		api<{ redirect_to: string }>('POST', '/sign-in/logout', { challenge })
			.then((r) => window.location.assign(r.redirect_to))
			.catch((e) => (error = errorMessage(e)));
	});
</script>

<svelte:head><title>Déconnexion — LibreDS</title></svelte:head>

<div class="auth-wrap">
	<div class="card auth-card">
		<Logo />
		<h1 style="font-size: 22px">Déconnexion</h1>
		{#if error}
			<div class="alert error" role="alert">{error}</div>
			<a class="btn" href="/connexion">Se connecter</a>
		{:else}
			<p class="muted" aria-busy="true" style="margin: 0">Fermeture de la session…</p>
		{/if}
	</div>
	<BrandFooter />
</div>
