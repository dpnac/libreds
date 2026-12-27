<script lang="ts">
	import { ApiError, api, type SecurityCheck, type SecurityScore, type SecurityScoreDay } from '#lib/api.ts';
	import Modal from '#lib/components/Modal.svelte';
	import { errorMessage, formatDate, formatDay, relative } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import Trend from './Trend.svelte';
	import { categoryLabels, checkTexts, itemDetails, stateText } from './texts.ts';

	let data = $state<SecurityScore | null>(null);
	let days = $state<SecurityScoreDay[]>([]);
	let period = $state(90);
	let error = $state('');
	let refreshing = $state(false);
	const canResolve = $derived(can('settings.write'));

	async function load(refresh = false) {
		try {
			data = await api<SecurityScore>('GET', '/security-score' + (refresh ? '?refresh=true' : ''));
			error = '';
		} catch (e) {
			error = errorMessage(e);
		}
	}
	async function loadHistory() {
		try {
			days = (await api<{ days: SecurityScoreDay[] }>('GET', `/security-score/history?days=${period}`)).days;
		} catch {
			days = [];
		}
	}
	$effect(() => {
		void load();
	});
	$effect(() => {
		void period;
		void loadHistory();
	});
	async function refresh() {
		refreshing = true;
		await load(true);
		refreshing = false;
	}

	type Tab = 'actions' | 'done' | 'accepted' | 'na';
	const initial = (typeof location !== 'undefined' ? location.hash.slice(1) : '') as Tab;
	let tab = $state<Tab>(['actions', 'done', 'accepted', 'na'].includes(initial) ? initial : 'actions');
	function show(t: Tab) {
		tab = t;
		open = null;
		history.replaceState(history.state, '', '#' + t);
	}

	const gain = (c: SecurityCheck) => Math.round((c.impact - c.points) * 10) / 10;
	function groupOf(c: SecurityCheck): Tab {
		if (c.status === 'not_applicable' || c.status === 'error') return 'na';
		if (c.resolution?.kind === 'accepted') return 'accepted';
		if (c.resolution?.kind === 'alternate' || c.status === 'pass') return 'done';
		return 'actions';
	}
	const lists = $derived.by(() => {
		const out: Record<Tab, SecurityCheck[]> = { actions: [], done: [], accepted: [], na: [] };
		for (const c of data?.checks ?? []) out[groupOf(c)].push(c);
		out.actions.sort((a, b) => gain(b) - gain(a) || b.impact - a.impact);
		out.accepted.sort((a, b) => gain(b) - gain(a));
		out.done.sort((a, b) => b.impact - a.impact);
		return out;
	});
	// Errors first among the checks that do not count.
	const naSorted = $derived([...lists.na].sort((a, b) => Number(b.status === 'error') - Number(a.status === 'error')));

	const num = (n: number) => n.toLocaleString('fr-FR', { maximumFractionDigits: 1 });
	function level(ratio: number): { label: string; cls: string } {
		if (ratio >= 0.8) return { label: 'Bon', cls: 'ok' };
		if (ratio >= 0.5) return { label: 'Moyen', cls: 'warn' };
		return { label: 'Faible', cls: 'bad' };
	}
	const statusChip: Record<SecurityCheck['status'], [string, string]> = {
		pass: ['Conforme', 'ok'],
		partial: ['Partiel', 'warn'],
		fail: ['Non conforme', 'bad'],
		not_applicable: ['Sans objet', ''],
		error: ['Erreur', 'bad']
	};
	// Change since the oldest snapshot of the period.
	const delta = $derived(data && days.length > 1 ? data.score - days[0].score : null);

	let open = $state<string | null>(null);
	let showTable = $state(false);

	// ------------------------------------------------------------ resolutions

	let resolving = $state<SecurityCheck | null>(null);
	let form = $state({ kind: 'alternate' as 'alternate' | 'accepted', reason: '' });
	let fErr = $state('');
	let busy = $state(false);
	function startResolve(c: SecurityCheck) {
		resolving = c;
		form = { kind: c.resolution?.kind ?? 'alternate', reason: c.resolution?.reason ?? '' };
		fErr = '';
	}
	async function saveResolve(ev: SubmitEvent) {
		ev.preventDefault();
		if (!resolving) return;
		if (!form.reason.trim()) {
			fErr = 'Indiquez la raison.';
			return;
		}
		busy = true;
		try {
			await api('PUT', `/security-score/checks/${resolving.id}/resolution`, { kind: form.kind, reason: form.reason.trim() });
			toast(form.kind === 'accepted' ? 'Risque accepté' : 'Point marqué comme traité autrement');
			resolving = null;
			await load();
		} catch (e) {
			fErr =
				e instanceof ApiError && e.code === 'validation_failed'
					? (e.details?.fields as Record<string, string> | undefined)?.reason === 'too_long'
						? 'La raison dépasse 500 caractères.'
						: 'Vérifiez les champs.'
					: errorMessage(e);
		} finally {
			busy = false;
		}
	}
	async function unresolve(c: SecurityCheck) {
		busy = true;
		try {
			await api('DELETE', `/security-score/checks/${c.id}/resolution`);
			toast('Traitement annulé');
			await load();
		} catch (e) {
			error = errorMessage(e);
		} finally {
			busy = false;
		}
	}
	const tabs: { id: Tab; label: string }[] = [
		{ id: 'actions', label: 'Actions recommandées' },
		{ id: 'done', label: 'Conformes' },
		{ id: 'accepted', label: 'Risques acceptés' },
		{ id: 'na', label: 'Sans objet' }
	];
</script>

<svelte:head><title>Score de sécurité — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Score de sécurité</h1>
		<p>Points de contrôle des comptes, des ordinateurs, de l’infrastructure et de l’exploitation, avec leur impact et la page qui les corrige.</p>
	</div>
	<button type="button" class="btn" disabled={refreshing} onclick={refresh}>{refreshing ? 'Calcul…' : 'Recalculer'}</button>
</div>

{#if error}<div class="alert error">{error}</div>{/if}

{#if data}
	{@const lv = level(data.max_points ? data.points / data.max_points : 0)}
	<div class="top">
		<section class="card pad hero">
			<span class="muted small">Score actuel</span>
			<div class="fig"><b>{data.score}</b><span class="muted">/ 100</span></div>
			<div class="row" style="gap: 8px; flex-wrap: wrap">
				<span class="chip {lv.cls}">{lv.label}</span>
				{#if delta !== null}
					<span class="small muted">{delta === 0 ? 'stable' : (delta > 0 ? '+' : '−') + Math.abs(delta)} sur {period === 365 ? '1 an' : `${period} jours`}</span>
				{/if}
			</div>
			<span class="small muted">{num(data.points)} points sur {data.max_points} · calculé {relative(data.computed_at)}</span>
		</section>
		<section class="card pad trend">
			<div class="row" style="justify-content: space-between; margin-bottom: 6px">
				<h2 class="h" style="margin: 0">Évolution</h2>
				<div class="pills" role="group" aria-label="Période">
					{#each [[30, '30 j'], [90, '90 j'], [365, '1 an']] as [d, l] (d)}
						<button type="button" class="pill" class:on={period === d} aria-pressed={period === d} onclick={() => (period = d as number)}>{l}</button>
					{/each}
				</div>
			</div>
			{#if days.length}
				<Trend {days} />
				<button type="button" class="lnk small" onclick={() => (showTable = !showTable)}>{showTable ? 'Masquer les valeurs' : 'Voir les valeurs'}</button>
				{#if showTable}
					<div class="tbl">
						<table class="t">
							<thead><tr><th>Jour</th><th>Score</th><th>Points</th></tr></thead>
							<tbody>
								{#each [...days].reverse() as d (d.day)}
									<tr><td>{formatDay(d.day)}</td><td>{d.score}</td><td>{num(d.points)} / {d.max_points}</td></tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
			{:else}
				<p class="small muted">Le score est relevé une fois par jour : la courbe apparaît après le premier relevé.</p>
			{/if}
		</section>
	</div>

	<section class="card pad" style="margin-top: 14px">
		<h2 class="h">Par catégorie</h2>
		<div class="meters">
			{#each data.categories as cat (cat.id)}
				{@const r = cat.max_points ? cat.points / cat.max_points : 0}
				<div class="meter">
					<span class="name">{categoryLabels[cat.id] ?? cat.id}</span>
					{#if cat.max_points}
						<span class="track {level(r).cls}" role="meter" aria-valuemin="0" aria-valuemax={cat.max_points} aria-valuenow={cat.points} aria-label={categoryLabels[cat.id]}
							><span class="fill" style:width="{Math.max(r * 100, r > 0 ? 2 : 0)}%"></span></span
						>
						<span class="val">{num(cat.points)} / {cat.max_points}</span>
					{:else}
						<span class="track"></span><span class="val muted">sans objet</span>
					{/if}
				</div>
			{/each}
		</div>
	</section>

	<div class="pills" role="tablist" style="margin: 18px 0 12px">
		{#each tabs as t (t.id)}
			<button type="button" role="tab" class="pill" class:on={tab === t.id} aria-selected={tab === t.id} onclick={() => show(t.id)}>
				{t.label}&nbsp;· {lists[t.id].length}
			</button>
		{/each}
	</div>

	<section class="card">
		{#each tab === 'na' ? naSorted : lists[tab] as c (c.id)}
			{@const tx = checkTexts[c.id]}
			{@const [sl, sc] = statusChip[c.status]}
			<div class="check" class:open={open === c.id}>
				<button type="button" class="head" aria-expanded={open === c.id} onclick={() => (open = open === c.id ? null : c.id)}>
					<span class="title">
						<b>{tx?.title ?? c.id}</b>
						<span class="small muted">{categoryLabels[c.category]} · {stateText(c)}</span>
					</span>
					<span class="side">
						{#if c.resolution?.kind === 'alternate'}<span class="chip accent">Traité autrement</span>
						{:else if c.resolution?.kind === 'accepted'}<span class="chip">Risque accepté</span>
						{:else}<span class="chip {sc}">{sl}</span>{/if}
						{#if tab === 'actions' || tab === 'accepted'}<span class="gain">+{num(gain(c))} pt{gain(c) >= 2 ? 's' : ''}</span>
						{:else if tab === 'done'}<span class="gain muted">{c.impact} pt{c.impact >= 2 ? 's' : ''}</span>{/if}
						<span class="chev" aria-hidden="true">{open === c.id ? '▴' : '▾'}</span>
					</span>
				</button>
				{#if open === c.id}
					<div class="body">
						{#if tx}
							<p><b>Risque.</b> {tx.risk}</p>
							<p><b>Correction.</b> {tx.fix}</p>
						{/if}
						<p class="small muted">Impact : {c.impact} point(s) sur {data.max_points}{c.status !== 'not_applicable' && c.status !== 'error' ? `, ${num(c.points)} obtenu(s)` : ''}.</p>
						{#if c.items_hidden}
							<p class="small muted">{c.affected} élément(s) concerné(s) : la liste demande un droit de lecture que votre rôle n’a pas.</p>
						{:else if c.items.length}
							<div class="small" style="font-weight: 600; margin-bottom: 4px">{tx?.items ?? 'Éléments concernés'} ({c.affected})</div>
							<ul class="items">
								{#each c.items as it, i (it.id ?? i)}
									<li>
										<span>{it.name}</span>
										{#if it.detail}<span class="muted">{itemDetails[it.detail] ?? it.detail}</span>{/if}
										{#if it.at}<span class="muted">· {c.category === 'devices' ? 'vu' : 'connexion'} {relative(it.at)}</span>
										{:else if c.id === 'inactive_users' || c.id === 'inactive_admins' || c.id === 'devices_stale'}<span class="muted">· jamais</span>{/if}
									</li>
								{/each}
							</ul>
							{#if c.affected > c.items.length}<p class="small muted">… et {c.affected - c.items.length} autre(s).</p>{/if}
						{/if}
						{#if c.resolution}
							<div class="alert {c.resolution.kind === 'accepted' ? 'warn' : 'ok'} small">
								{c.resolution.kind === 'accepted' ? 'Risque accepté' : 'Traité autrement'} par {c.resolution.by || 'inconnu'} le {formatDate(c.resolution.at)} :
								{c.resolution.reason}
							</div>
						{/if}
						<div class="row" style="gap: 8px; flex-wrap: wrap">
							{#if c.status !== 'not_applicable'}<a class="btnp sm" href={c.link}>{tx?.action ?? 'Corriger'}</a>{/if}
							{#if canResolve && c.status !== 'not_applicable' && c.status !== 'error'}
								{#if c.resolution}
									<button type="button" class="btn sm" disabled={busy} onclick={() => unresolve(c)}>Annuler le traitement</button>
									<button type="button" class="btn sm" onclick={() => startResolve(c)}>Modifier</button>
								{:else if c.status !== 'pass'}
									<button type="button" class="btn sm" onclick={() => startResolve(c)}>Traiter autrement ou accepter</button>
								{/if}
							{/if}
						</div>
					</div>
				{/if}
			</div>
		{:else}
			<p class="muted pad">
				{tab === 'actions' ? 'Aucune action : tous les points applicables sont conformes ou traités.' : tab === 'accepted' ? 'Aucun risque accepté.' : 'Aucun point.'}
			</p>
		{/each}
	</section>
{/if}

{#if resolving}
	<Modal title={checkTexts[resolving.id]?.title ?? resolving.id} onclose={() => (resolving = null)}>
		<form class="stack" onsubmit={saveResolve}>
			<div class="stack" style="gap: 8px" role="radiogroup" aria-label="Décision">
				<label class="opt"
					><input type="radio" name="kind" value="alternate" bind:group={form.kind} />
					<span><b>Traité autrement</b><br /><span class="small muted">Le risque est couvert par une autre mesure (autre outil, procédure). Le point compte comme conforme.</span></span></label
				>
				<label class="opt"
					><input type="radio" name="kind" value="accepted" bind:group={form.kind} />
					<span><b>Risque accepté</b><br /><span class="small muted">Le risque est connu et accepté. Le point ne rapporte rien et sort des actions recommandées.</span></span></label
				>
			</div>
			<label class="field">
				<span>Raison (gardée dans le journal d’audit)</span>
				<textarea class="inp" rows="3" maxlength="500" bind:value={form.reason}></textarea>
			</label>
			{#if fErr}<div class="alert error small">{fErr}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (resolving = null)}>Annuler</button>
				<button type="submit" class="btnp" disabled={busy}>Enregistrer</button>
			</div>
		</form>
	</Modal>
{/if}

<style>
	.pad { padding: 14px 16px; }
	.btnp.sm { font-size: 13px; padding: 7px 12px; }
	.h { margin: 0 0 10px; font-size: 15px; }
	.top { display: flex; gap: 14px; flex-wrap: wrap; align-items: stretch; }
	.hero { flex: 1 1 220px; display: flex; flex-direction: column; gap: 8px; }
	.trend { flex: 3 1 420px; min-width: 0; }
	.fig { display: flex; align-items: baseline; gap: 6px; }
	.fig b { font-size: 56px; line-height: 1; font-weight: 600; }
	.pills { display: flex; flex-wrap: wrap; gap: 6px; }
	.pill { font: inherit; font-size: 13px; border: 1px solid var(--border); background: var(--surface); border-radius: 999px; padding: 5px 12px; cursor: pointer; color: var(--text); }
	.pill.on { background: var(--accent-bg); border-color: #c7d2fe; color: var(--link); font-weight: 600; }
	.tbl { max-height: 240px; overflow: auto; margin-top: 8px; border: 1px solid var(--line); border-radius: 8px; }
	.tbl td { font-variant-numeric: tabular-nums; padding: 6px 12px; }
	.meters { display: grid; gap: 10px; }
	.meter { display: grid; grid-template-columns: 130px 1fr 80px; align-items: center; gap: 12px; font-size: 13px; }
	.meter .val { text-align: right; font-variant-numeric: tabular-nums; }
	.track { height: 8px; border-radius: 999px; background: #f2f4f7; overflow: hidden; display: block; }
	.track.ok { background: var(--accent-bg); }
	.track.ok .fill { background: var(--primary); }
	.track.warn { background: var(--warn-bg); }
	.track.warn .fill { background: var(--warn); }
	.track.bad { background: var(--danger-bg); }
	.track.bad .fill { background: var(--danger); }
	.fill { display: block; height: 100%; border-radius: 999px; }
	@media (max-width: 560px) {
		.meter { grid-template-columns: 1fr auto; }
		.meter .track { grid-column: 1 / -1; grid-row: 2; }
	}
	.check { border-bottom: 1px solid var(--line); }
	.check:last-child { border-bottom: 0; }
	.check .head { width: 100%; display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 12px 16px; border: 0; background: none; font: inherit; color: inherit; text-align: left; cursor: pointer; }
	.check .head:hover, .check.open .head { background: #f9fafb; }
	.title { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
	.side { display: flex; align-items: center; gap: 10px; flex-shrink: 0; }
	.gain { font-weight: 600; font-size: 13px; min-width: 52px; text-align: right; font-variant-numeric: tabular-nums; }
	.chev { color: var(--muted); font-size: 12px; }
	.body { padding: 4px 16px 16px; display: flex; flex-direction: column; gap: 8px; font-size: 14px; }
	.body p { margin: 0; }
	.items { margin: 0; padding-left: 18px; font-size: 13px; columns: 2 280px; }
	.items li { break-inside: avoid; padding: 1px 0; }
	.items li span + span { margin-left: 4px; }
	.opt { display: flex; gap: 8px; align-items: flex-start; font-size: 14px; cursor: pointer; }
	.opt input { margin-top: 3px; }
	@media (max-width: 560px) {
		.check .head { flex-direction: column; align-items: flex-start; }
	}
</style>
