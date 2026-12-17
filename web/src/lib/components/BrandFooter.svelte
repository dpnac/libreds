<script lang="ts">
	// Links and footer text of the branding, under the sign-in cards and
	// at the bottom of Mon espace.
	import { branding } from '#lib/branding.svelte.ts';

	const b = $derived(branding.value);
</script>

{#if b.links.length || b.footer}
	<footer class="brand-footer small">
		{#if b.links.length}
			<nav class="links" aria-label="Liens utiles">
				{#each b.links as l (l.url + l.label)}<a href={l.url} target="_blank" rel="noopener noreferrer">{l.label}</a>{/each}
			</nav>
		{/if}
		{#if b.footer}<p class="muted">{b.footer}</p>{/if}
	</footer>
{/if}

<style>
	.brand-footer { display: flex; flex-direction: column; align-items: center; gap: 6px; text-align: center; max-width: 560px; }
	.links { display: flex; flex-wrap: wrap; justify-content: center; gap: 6px 16px; }
	p { margin: 0; white-space: pre-line; }
</style>
