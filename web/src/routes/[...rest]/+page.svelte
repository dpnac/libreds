<script lang="ts">
	import { page } from '$app/state';
	import { findItem, phases } from '#lib/nav.ts';

	const item = $derived(findItem(page.url.pathname));
</script>

<svelte:head><title>{item?.label ?? 'Page introuvable'} — LibreDS</title></svelte:head>

{#if item}
	<div class="page-head"><div><h1>{item.label}</h1></div></div>
	<div class="card pad stack">
		<b>Disponible dans une prochaine version</b>
		<p class="muted" style="margin: 0">
			Cette section arrive avec la phase {item.phase} : {phases[item.phase]}.
		</p>
		<div><a class="btn" href="/">Retour à la vue d’ensemble</a></div>
	</div>
{:else}
	<div class="page-head"><div><h1>Page introuvable</h1></div></div>
	<div class="card pad"><a href="/">Retour à la vue d’ensemble</a></div>
{/if}
