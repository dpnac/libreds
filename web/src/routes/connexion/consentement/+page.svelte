<script lang="ts">
	// Consent of the single sign-on: the applications are the organization's
	// own, so LibreDS answers without asking, after checking the groups.
	import { page } from '$app/state';
	import { api, ApiError } from '#lib/api.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import BrandFooter from '#lib/components/BrandFooter.svelte';
	import Logo from '#lib/components/Logo.svelte';

	let error = $state('');
	let appName = $state('');

	$effect(() => {
		const challenge = page.url.searchParams.get('consent_challenge') ?? '';
		api<{ redirect_to: string }>('POST', '/sign-in/consent', { challenge })
			.then((r) => window.location.assign(r.redirect_to))
			.catch((e) => {
				if (e instanceof ApiError && e.code === 'app_not_allowed') {
					appName = ((e.details?.app as { name?: string } | undefined)?.name ?? '').toString();
				}
				error = errorMessage(e);
			});
	});
</script>

<svelte:head><title>Connexion — LibreDS</title></svelte:head>

<div class="auth-wrap">
	<div class="card auth-card">
		<Logo />
		{#if error}
			<h1 style="font-size: 22px">{appName ? `Accès refusé à ${appName}` : 'Connexion impossible'}</h1>
			<div class="alert error" role="alert">{error}</div>
			{#if appName}<p class="muted small" style="margin: 0">Demandez l’accès à votre administrateur : il dépend de vos groupes.</p>{/if}
			<a class="btn" href="/compte">Mon espace</a>
		{:else}
			<h1 style="font-size: 22px">Connexion</h1>
			<p class="muted" aria-busy="true" style="margin: 0">Redirection vers l’application…</p>
		{/if}
	</div>
	<BrandFooter />
</div>
