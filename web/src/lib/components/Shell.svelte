<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import type { Snippet } from 'svelte';
	import { api } from '#lib/api.ts';
	import { nav, type NavItem } from '#lib/nav.ts';
	import { auth, can, refresh } from '#lib/session.svelte.ts';
	import { initials } from '#lib/format.ts';
	import Logo from './Logo.svelte';
	import { toasts } from '#lib/toast.svelte.ts';

	let { children }: { children: Snippet } = $props();

	const account = $derived(auth.session!.account);
	const ini = $derived(initials(account));

	let menuOpen = $state(false);
	let paletteOpen = $state(false);
	let query = $state('');
	let paletteInput: HTMLInputElement | undefined = $state();

	const allItems = nav.flatMap((g) => g.items.map((it) => ({ ...it, group: g.label })));
	const matches = $derived(
		allItems.filter((it) => (it.label + ' ' + it.group).toLowerCase().includes(query.trim().toLowerCase())).slice(0, 8)
	);

	function visible(it: NavItem): boolean {
		return !it.perm || can(it.perm);
	}

	function active(it: NavItem): boolean {
		const p = page.url.pathname;
		return it.path === '/' ? p === '/' : p === it.path || p.startsWith(it.path + '/');
	}

	async function logout() {
		await api('POST', '/auth/logout').catch(() => {});
		await refresh();
	}

	function openPalette() {
		query = '';
		paletteOpen = true;
		queueMicrotask(() => paletteInput?.focus());
	}

	function onKey(e: KeyboardEvent) {
		if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
			e.preventDefault();
			openPalette();
		} else if (e.key === 'Escape') {
			paletteOpen = false;
		}
	}

	function choose(path: string) {
		paletteOpen = false;
		menuOpen = false;
		goto(path);
	}
</script>

<svelte:window onkeydown={onKey} />

<div class="layout">
	<aside class="side" class:open={menuOpen}>
		<div class="brand"><Logo subtitle="Console d’administration" /></div>
		<nav aria-label="Navigation principale">
			{#each nav as g (g.label)}
				{@const items = g.items.filter(visible)}
				{#if items.length}
					<span class="group">{g.label}</span>
					{#each items as it (it.path)}
						<a
							href={it.path}
							class="nb"
							class:active={active(it)}
							class:soon={it.phase > 1}
							title={it.phase > 1 ? 'Disponible dans une prochaine version' : undefined}
							onclick={() => (menuOpen = false)}>{it.label}</a
						>
					{/each}
				{/if}
			{/each}
		</nav>
		<a class="src" href="https://github.com/dpnac/libreds" target="_blank" rel="noopener noreferrer">Code source · AGPL-3.0</a>
	</aside>

	<main>
		<header class="hdr">
			<button type="button" class="btn mbar" aria-label="Menu" onclick={() => (menuOpen = !menuOpen)}>☰</button>
			<button type="button" class="search" onclick={openPalette}>
				<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"
					><circle cx="11" cy="11" r="7"></circle><path d="M20 20l-3.5-3.5"></path></svg
				>
				<span>Rechercher…</span><span class="kbd hide-m">Ctrl K</span>
			</button>
			<div class="right">
				<a class="btn sm hide-m" href="/me">Mon espace</a>
				<a class="avatar" href="/me" title={account.display_name || account.username}>{ini}</a>
				<button type="button" class="btn sm" onclick={logout}>Déconnexion</button>
			</div>
		</header>
		<div class="cnt">
			{@render children()}
		</div>
	</main>
</div>

<div class="toasts" role="status" aria-live="polite">
	{#each toasts as t (t.id)}<div class="toast">{t.text}</div>{/each}
</div>

{#if paletteOpen}
	<div class="ovl" role="presentation" onclick={() => (paletteOpen = false)}>
		<div class="palette card" role="dialog" aria-label="Recherche" tabindex="-1" onclick={(e) => e.stopPropagation()} onkeydown={() => {}}>
			<input
				class="inp"
				placeholder="Aller à une page…"
				bind:value={query}
				bind:this={paletteInput}
				onkeydown={(e) => e.key === 'Enter' && matches[0] && choose(matches[0].path)}
			/>
			<ul>
				{#each matches as m (m.path)}
					<li><button type="button" onclick={() => choose(m.path)}><span>{m.label}</span><span class="muted small">{m.group}</span></button></li>
				{:else}
					<li class="muted small" style="padding: 10px">Aucun résultat</li>
				{/each}
			</ul>
		</div>
	</div>
{/if}

<style>
	.toasts { position: fixed; bottom: 20px; left: 50%; transform: translateX(-50%); display: flex; flex-direction: column; gap: 8px; z-index: 60; width: max-content; max-width: calc(100vw - 32px); }
	.toast { background: #0f172a; color: #fff; font-size: 14px; border-radius: 10px; padding: 10px 16px; box-shadow: 0 8px 24px rgba(15, 23, 42, .25); }
	.layout { display: flex; min-height: 100vh; }
	.side { flex: 0 0 248px; background: var(--side); color: var(--side-text); padding: 20px 14px; display: flex; flex-direction: column; gap: 16px; position: sticky; top: 0; height: 100vh; overflow-y: auto; }
	.brand { padding: 4px 8px; color: #fff; }
	nav { display: flex; flex-direction: column; gap: 1px; }
	.group { font-size: 11px; letter-spacing: .08em; text-transform: uppercase; color: var(--side-muted); padding: 12px 10px 4px; }
	.nb { font-size: 14px; text-decoration: none; color: var(--side-text); padding: 7px 10px; border-radius: 8px; }
	.nb:hover { background: var(--side-hover); color: #fff; }
	.nb.active { background: var(--side-hover); color: #fff; font-weight: 600; }
	.nb.soon { opacity: .55; }
	.src { margin-top: auto; font-size: 12px; color: var(--side-muted); padding: 4px 10px; text-decoration: none; }
	.src:hover { color: #fff; text-decoration: underline; }
	main { flex: 1 1 auto; min-width: 0; display: flex; flex-direction: column; }
	.hdr { display: flex; align-items: center; gap: 12px; padding: 14px 32px; background: var(--surface); border-bottom: 1px solid var(--border); }
	.search { flex: 1 1 240px; min-width: 0; max-width: 520px; display: flex; align-items: center; gap: 8px; border: 1px solid var(--border-strong); border-radius: 8px; padding: 9px 12px; color: var(--muted); font: inherit; background: var(--surface); cursor: pointer; text-align: left; }
	.search span:first-of-type { flex: 1; }
	.kbd { font-size: 12px; border: 1px solid var(--border-strong); border-radius: 4px; padding: 1px 6px; }
	.right { margin-left: auto; display: flex; align-items: center; gap: 12px; }
	.right a { text-decoration: none; }
	.avatar { width: 36px; height: 36px; font-size: 14px; text-decoration: none; }
	.cnt { padding: 28px 32px 48px; display: flex; flex-direction: column; gap: 20px; max-width: 1280px; width: 100%; }
	.mbar { display: none; }
	.ovl { position: fixed; inset: 0; background: rgba(15, 23, 42, .45); display: flex; justify-content: center; padding-top: 12vh; z-index: 10; }
	.palette { width: min(560px, calc(100vw - 32px)); height: fit-content; padding: 10px; }
	.palette ul { list-style: none; margin: 8px 0 0; padding: 0; }
	.palette li button { width: 100%; display: flex; justify-content: space-between; font: inherit; border: 0; background: none; padding: 9px 10px; border-radius: 8px; cursor: pointer; text-align: left; color: var(--text); }
	.palette li button:hover, .palette li:first-child button { background: #f5f7ff; }
	@media (max-width: 760px) {
		.layout { flex-direction: column; }
		.side { display: none; position: static; height: auto; }
		.side.open { display: flex; }
		.mbar { display: inline-block; }
		.hdr, .cnt { padding-left: 16px; padding-right: 16px; }
		.hdr, .right { gap: 8px; }
	}
</style>
