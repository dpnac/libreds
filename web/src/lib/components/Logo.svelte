<script lang="ts">
	let { size = 32, subtitle = '' }: { size?: number; subtitle?: string } = $props();
</script>

<div class="logo">
	<div class="mark" style:width="{size}px" style:height="{size}px">
		<svg width={size * 0.56} height={size * 0.56} viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="2" aria-hidden="true"
			><path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"></path></svg
		>
	</div>
	<div class="txt">
		<span class="name">LibreDS</span>
		{#if subtitle}<span class="sub">{subtitle}</span>{/if}
	</div>
</div>

<style>
	.logo { display: flex; align-items: center; gap: 10px; }
	.mark { border-radius: 8px; background: var(--primary); display: flex; align-items: center; justify-content: center; }
	.txt { display: flex; flex-direction: column; }
	.name { font-weight: 700; font-size: 15px; }
	.sub { font-size: 12px; color: var(--side-muted); }
</style>
