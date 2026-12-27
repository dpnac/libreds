<script lang="ts">
	// Daily score over the chosen period: one series, values 0–100.
	import type { SecurityScoreDay } from '#lib/api.ts';

	let { days }: { days: SecurityScoreDay[] } = $props();

	let width = $state(0);
	let active = $state<number | null>(null);
	const height = 150;
	const pad = { top: 10, right: 12, bottom: 22, left: 34 };
	const plotW = $derived(Math.max(0, width - pad.left - pad.right));
	const plotH = height - pad.top - pad.bottom;

	const x = (i: number) => pad.left + (days.length <= 1 ? plotW / 2 : (i / (days.length - 1)) * plotW);
	const y = (v: number) => pad.top + plotH - (v / 100) * plotH;
	const path = $derived(days.map((d, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(d.score).toFixed(1)}`).join(''));

	const fmt = (day: string, long = false) =>
		new Date(day + 'T12:00:00').toLocaleDateString('fr-FR', long ? { day: 'numeric', month: 'long', year: 'numeric' } : { day: 'numeric', month: 'short' });

	function pick(ev: PointerEvent) {
		if (!days.length) return;
		const r = (ev.currentTarget as SVGElement).getBoundingClientRect();
		const px = ev.clientX - r.left - pad.left;
		active = days.length === 1 ? 0 : Math.max(0, Math.min(days.length - 1, Math.round((px / plotW) * (days.length - 1))));
	}
	function key(ev: KeyboardEvent) {
		if (!days.length) return;
		if (ev.key === 'ArrowLeft' || ev.key === 'ArrowRight') {
			ev.preventDefault();
			const step = ev.key === 'ArrowLeft' ? -1 : 1;
			active = Math.max(0, Math.min(days.length - 1, (active ?? days.length - 1) + (active === null ? 0 : step)));
		} else if (ev.key === 'Escape') active = null;
	}
	const label = $derived(
		days.length
			? `Évolution du score : ${days[0].score} le ${fmt(days[0].day, true)}, ${days[days.length - 1].score} le ${fmt(days[days.length - 1].day, true)}`
			: 'Évolution du score : pas encore de relevé'
	);
</script>

<div class="wrap" bind:clientWidth={width}>
	{#if width > 0}
		<svg
			{width}
			{height}
			role="slider"
			aria-label={label}
			aria-valuemin={0}
			aria-valuemax={Math.max(days.length - 1, 0)}
			aria-valuenow={active ?? Math.max(days.length - 1, 0)}
			aria-valuetext={active !== null && days[active] ? `${fmt(days[active].day, true)} : ${days[active].score} sur 100` : label}
			tabindex="0"
			onpointermove={pick}
			onpointerleave={() => (active = null)}
			onkeydown={key}
			onblur={() => (active = null)}
		>
			{#each [0, 50, 100] as t (t)}
				<line class="grid" x1={pad.left} x2={pad.left + plotW} y1={y(t)} y2={y(t)} />
				<text class="tick" x={pad.left - 8} y={y(t) + 4} text-anchor="end">{t}</text>
			{/each}
			{#if days.length}
				<text class="tick" x={pad.left} y={height - 4} text-anchor="start">{fmt(days[0].day)}</text>
				{#if days.length > 1}<text class="tick" x={pad.left + plotW} y={height - 4} text-anchor="end">{fmt(days[days.length - 1].day)}</text>{/if}
				<path class="line" d={path} />
				{#if days.length === 1}<circle class="dot" cx={x(0)} cy={y(days[0].score)} r="4" />{/if}
				{#if active !== null}
					<line class="cross" x1={x(active)} x2={x(active)} y1={pad.top} y2={pad.top + plotH} />
					<circle class="dot" cx={x(active)} cy={y(days[active].score)} r="4" />
				{/if}
			{/if}
		</svg>
		{#if active !== null}
			{@const d = days[active]}
			<div class="tip" style:left="{Math.min(Math.max(x(active), 70), width - 70)}px" style:top="{Math.max(y(d.score) - 46, 0)}px" aria-live="polite">
				<span class="muted">{fmt(d.day, true)}</span>
				<b>{d.score}</b> / 100
			</div>
		{/if}
	{/if}
</div>

<style>
	.wrap { position: relative; width: 100%; }
	svg { display: block; outline: none; touch-action: pan-y; }
	svg:focus-visible { outline: 2px solid #c7d2fe; border-radius: 6px; }
	.grid { stroke: var(--line); stroke-width: 1; }
	.tick { font-size: 11px; fill: var(--muted); }
	.line { fill: none; stroke: var(--primary); stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; }
	.cross { stroke: var(--border-strong); stroke-width: 1; }
	.dot { fill: var(--primary); stroke: var(--surface); stroke-width: 2; }
	.tip {
		position: absolute; transform: translateX(-50%); pointer-events: none; white-space: nowrap;
		background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 4px 9px; font-size: 12px;
		box-shadow: 0 2px 8px rgba(15, 23, 42, .08); display: flex; gap: 6px; align-items: baseline;
	}
	.tip b { font-size: 14px; }
</style>
