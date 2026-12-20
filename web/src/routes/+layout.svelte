<script lang="ts">
	import '@fontsource-variable/inter';
	import '../app.css';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { afterSignIn, arrived, auth, refresh, requiredPath, watchSession } from '#lib/session.svelte.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import Shell from '#lib/components/Shell.svelte';
	import SessionWarning from '#lib/components/SessionWarning.svelte';
	import { loadBranding } from '#lib/branding.svelte.ts';
	import type { Snippet } from 'svelte';

	let { children }: { children: Snippet } = $props();

	// Pages reachable before sign-in is complete; they render without the shell.
	const authPages = ['/login', '/setup', '/enroll', '/password'];
	// Pages of directory users (single sign-on, Mon espace): they have their
	// own session and never use the administrator's.
	const isUserPage = (path: string) => path === '/compte' || path.startsWith('/compte/') || path === '/connexion' || path.startsWith('/connexion/');
	let loadError = $state('');

	$effect(() => {
		loadBranding();
	});
	// An expired session goes back to the sign-in page.
	$effect(() => watchSession(() => isUserPage(window.location.pathname)));

	const userPage = $derived(isUserPage(page.url.pathname));

	$effect(() => {
		if (userPage || auth.loaded) return;
		refresh().catch((e) => (loadError = errorMessage(e)));
	});

	// Whether a sign-in page may be shown in the current state. A signed-in
	// administrator without TOTP (require_totp off) may still enroll.
	function bareAllowed(path: string): boolean {
		const need = requiredPath();
		if (need) return path === need;
		return path === '/enroll' && !!auth.session && !auth.session.account.totp_enabled;
	}

	// Send the user where the sign-in state requires.
	$effect(() => {
		const path = page.url.pathname;
		if (!auth.loaded || isUserPage(path)) return;
		const need = requiredPath();
		if (need && path !== need) {
			goto(need, { replaceState: true });
		} else if (!need && authPages.includes(path) && !bareAllowed(path)) {
			goto(afterSignIn(), { replaceState: true });
		} else if (!need && !authPages.includes(path)) {
			arrived();
		}
	});

	const bare = $derived(authPages.includes(page.url.pathname));
	const ready = $derived(auth.loaded && (bare ? bareAllowed(page.url.pathname) : requiredPath() === null));
</script>

{#if userPage}
	{@render children()}
{:else if loadError}
	<div class="auth-wrap"><div class="alert error">{loadError}</div></div>
{:else if !ready}
	<div class="auth-wrap muted" aria-busy="true">Chargement…</div>
{:else if bare}
	{@render children()}
{:else}
	<Shell>{@render children()}</Shell>
	<SessionWarning />
{/if}
