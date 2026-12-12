<script lang="ts">
	import '@fontsource-variable/inter';
	import '../app.css';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { auth, refresh, requiredPath } from '#lib/session.svelte.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import Shell from '#lib/components/Shell.svelte';
	import type { Snippet } from 'svelte';

	let { children }: { children: Snippet } = $props();

	// Pages reachable before sign-in is complete; they render without the shell.
	const authPages = ['/login', '/setup', '/enroll', '/password'];
	let loadError = $state('');

	$effect(() => {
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
		if (!auth.loaded) return;
		const path = page.url.pathname;
		const need = requiredPath();
		if (need && path !== need) {
			goto(need, { replaceState: true });
		} else if (!need && authPages.includes(path) && !bareAllowed(path)) {
			goto('/', { replaceState: true });
		}
	});

	const bare = $derived(authPages.includes(page.url.pathname));
	const ready = $derived(auth.loaded && (bare ? bareAllowed(page.url.pathname) : requiredPath() === null));
</script>

{#if loadError}
	<div class="auth-wrap"><div class="alert error">{loadError}</div></div>
{:else if !ready}
	<div class="auth-wrap muted" aria-busy="true">Chargement…</div>
{:else if bare}
	{@render children()}
{:else}
	<Shell>{@render children()}</Shell>
{/if}
