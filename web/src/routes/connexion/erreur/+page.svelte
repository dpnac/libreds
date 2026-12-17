<script lang="ts">
	// Errors of the OAuth 2.0 server (Hydra), e.g. an unknown application or
	// a redirect address that is not registered.
	import { page } from '$app/state';
	import BrandFooter from '#lib/components/BrandFooter.svelte';
	import Logo from '#lib/components/Logo.svelte';

	const known: Record<string, string> = {
		invalid_client: 'Application inconnue ou désactivée.',
		invalid_request: 'La demande de l’application est invalide (adresse de redirection non déclarée ?).',
		unauthorized_client: 'Cette application n’est pas autorisée à utiliser ce mode de connexion.',
		access_denied: 'Accès refusé.',
		invalid_scope: 'L’application demande des autorisations inconnues.',
		request_forbidden: 'Demande refusée.',
		login_required: 'Connexion requise.'
	};
	const code = page.url.searchParams.get('error') ?? '';
	const description = page.url.searchParams.get('error_description') ?? '';
	const hint = page.url.searchParams.get('error_hint') ?? '';
</script>

<svelte:head><title>Erreur de connexion — LibreDS</title></svelte:head>

<div class="auth-wrap">
	<div class="card auth-card">
		<Logo />
		<h1 style="font-size: 22px">Connexion impossible</h1>
		<div class="alert error" role="alert">{known[code] ?? 'L’application n’a pas pu vous connecter.'}</div>
		{#if description || hint}
			<details>
				<summary class="small muted">Détails techniques</summary>
				<p class="small mono" style="margin: 6px 0 0; word-break: break-word">{code}{description ? ` : ${description}` : ''}{hint ? ` (${hint})` : ''}</p>
			</details>
		{/if}
		<a class="btn" href="/compte">Mon espace</a>
	</div>
	<BrandFooter />
</div>
