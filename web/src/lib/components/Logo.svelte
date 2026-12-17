<script lang="ts">
	import { branding } from '#lib/branding.svelte.ts';

	let { size = 32, subtitle = '' }: { size?: number; subtitle?: string } = $props();
	const b = $derived(branding.value);
	// A custom logo usually carries the name: show text only when one is set.
	const name = $derived(b.display_name || (b.logo_url ? '' : 'LibreDS'));
</script>

<div class="logo">
	{#if b.logo_url}
		<span class="img" style:height="{size}px"><img src={b.logo_url} alt={name ? '' : 'Logo'} style:max-height="{size - 4}px" /></span>
	{:else}
		<div class="mark" style:width="{size}px" style:height="{size}px">
			<svg width={size * 0.56} height={size * 0.56} viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="2" aria-hidden="true"
				><path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"></path></svg
			>
		</div>
	{/if}
	{#if name || subtitle}
		<div class="txt">
			{#if name}<span class="name">{name}</span>{/if}
			{#if subtitle}<span class="sub">{subtitle}</span>{/if}
		</div>
	{/if}
</div>

<style>
	.logo { display: flex; align-items: center; gap: 10px; min-width: 0; }
	.mark { border-radius: 8px; background: var(--primary); display: flex; align-items: center; justify-content: center; flex: none; }
	.img { display: inline-flex; align-items: center; justify-content: center; background: #fff; border-radius: 8px; padding: 2px 4px; flex: none; max-width: 160px; }
	.img img { max-width: 152px; object-fit: contain; display: block; }
	.txt { display: flex; flex-direction: column; min-width: 0; }
	.name { font-weight: 700; font-size: 15px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
	.sub { font-size: 12px; color: var(--side-muted); }
</style>
