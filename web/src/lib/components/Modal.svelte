<script lang="ts">
	import type { Snippet } from 'svelte';

	let { title, onclose, children, wide = false }: { title: string; onclose: () => void; children: Snippet; wide?: boolean } = $props();
	let dialog: HTMLDialogElement;

	$effect(() => {
		dialog.showModal();
	});
</script>

<dialog bind:this={dialog} class:wide onclose={onclose} aria-label={title}>
	<div class="head">
		<h2>{title}</h2>
		<button type="button" class="x" aria-label="Fermer" onclick={() => dialog.close()}>×</button>
	</div>
	{@render children()}
</dialog>

<style>
	dialog { border: 1px solid var(--border); border-radius: 14px; padding: 22px; width: min(520px, calc(100vw - 32px)); color: var(--text); }
	dialog.wide { width: min(880px, calc(100vw - 32px)); }
	@media (max-width: 560px) { dialog.wide { padding: 16px; } }
	dialog::backdrop { background: rgba(15, 23, 42, .45); }
	.head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; }
	.x { font-size: 22px; line-height: 1; border: 0; background: none; cursor: pointer; color: var(--muted); }
</style>
