<script lang="ts">
	// Logout requested by an application: ends the single sign-on session
	// and goes back where the application asked. A request without an ID
	// token (any page can send the browser here) waits for a confirmation.
	import { page } from '$app/state';
	import { api, ApiError } from '#lib/api.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import BrandFooter from '#lib/components/BrandFooter.svelte';
	import Logo from '#lib/components/Logo.svelte';

	let error = $state('');
	let confirming = $state(false);
	let busy = $state(false);

	function send(confirm: boolean) {
		busy = true;
		const challenge = page.url.searchParams.get('logout_challenge') ?? '';
		api<{ redirect_to: string }>('POST', '/sign-in/logout', { challenge, confirm })
			.then((r) => window.location.assign(r.redirect_to))
			.catch((e) => {
				busy = false;
				if (e instanceof ApiError && e.code === 'logout_confirmation_required') confirming = true;
				else error = errorMessage(e);
			});
	}

	$effect(() => send(false));
</script>

<svelte:head><title>Déconnexion — LibreDS</title></svelte:head>

<div class="auth-wrap">
	<div class="card auth-card">
		<Logo />
		<h1 style="font-size: 22px">Déconnexion</h1>
		{#if error}
			<div class="alert error" role="alert">{error}</div>
			<a class="btn" href="/connexion">Se connecter</a>
		{:else if confirming}
			<p style="margin: 0 0 16px">
				Une page demande la fermeture de votre session d’authentification unique. Vous serez déconnecté
				de toutes les applications ouvertes avec ce compte dans ce navigateur.
			</p>
			<div style="display: flex; gap: 8px; flex-wrap: wrap">
				<button type="button" class="btnp" disabled={busy} onclick={() => send(true)}>Se déconnecter</button>
				<a class="btn" href="/compte">Rester connecté</a>
			</div>
		{:else}
			<p class="muted" aria-busy="true" style="margin: 0">Fermeture de la session…</p>
		{/if}
	</div>
	<BrandFooter />
</div>
