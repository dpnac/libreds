<script lang="ts">
	import { api, type SignIn, type SignInSummary } from '#lib/api.ts';
	import { caActionsShort, describeAgent, errorMessage, failureReasons, formatDate, relative, signInMethods, signInSources } from '#lib/i18n.ts';

	let list = $state<SignIn[]>([]);
	let summary = $state<SignInSummary | null>(null);
	let nextBefore = $state<number | null>(null);
	let q = $state('');
	let outcome = $state('');
	let source = $state('');
	let period = $state('7');
	let error = $state('');
	let loading = $state(true);

	const outcomes: [string, string][] = [
		['', 'Toutes'],
		['success', 'Réussies'],
		['failure', 'Échecs']
	];
	const periods: [string, string][] = [
		['1', 'Dernières 24 h'],
		['7', '7 derniers jours'],
		['30', '30 derniers jours'],
		['', 'Tout l’historique']
	];

	function query(before?: number): string {
		const p = new URLSearchParams({ limit: '50' });
		if (q.trim()) p.set('q', q.trim());
		if (outcome) p.set('outcome', outcome);
		if (source) p.set('source', source);
		if (period) p.set('since', new Date(Date.now() - Number(period) * 86400_000).toISOString());
		if (before) p.set('before', String(before));
		return '/sign-ins?' + p.toString();
	}

	async function load(more = false) {
		error = '';
		try {
			const r = await api<{ sign_ins: SignIn[]; next_before?: number; summary?: SignInSummary }>('GET', query(more ? (nextBefore ?? undefined) : undefined));
			list = more ? [...list, ...r.sign_ins] : r.sign_ins;
			nextBefore = r.next_before ?? null;
			if (r.summary) summary = r.summary;
		} catch (e) {
			error = errorMessage(e);
		} finally {
			loading = false;
		}
	}

	// Reload when a filter changes (debounced for the search box).
	$effect(() => {
		void outcome;
		void source;
		void period;
		void q;
		const t = setTimeout(() => load(), 250);
		return () => clearTimeout(t);
	});

	function where(e: SignIn): string {
		if (e.source === 'app') return e.app_name || e.app_id || 'Application';
		return signInSources[e.source] ?? e.source;
	}

	function reason(e: SignIn): string {
		if (!e.reason) return '';
		const r = failureReasons[e.reason] ?? e.reason;
		return e.session_ended ? r + ' · connexion interrompue' : r;
	}

	// The conditional access rules that applied: those in force first.
	function rules(e: SignIn): { name: string; text: string; chip: string }[] {
		return (e.conditional_access ?? []).map((r) => {
			let text: string;
			if (r.action === 'block') text = r.report ? 'Aurait bloqué (rapport)' : 'Bloquée';
			else if (r.outcome === 'satisfied') text = `${caActionsShort[r.action] ?? r.action} : satisfaite`;
			else text = `${caActionsShort[r.action] ?? r.action} : ${r.report ? 'aurait été exigée (rapport)' : 'exigée'}`;
			return { name: r.name, text, chip: r.report ? '' : r.outcome === 'blocked' ? 'bad' : r.outcome === 'required' ? 'warn' : 'ok' };
		});
	}

	function methods(e: SignIn): string {
		return (e.methods ?? []).map((m) => signInMethods[m] ?? m).join(' + ');
	}

	function pick(account: string) {
		q = account;
		outcome = 'failure';
		source = '';
	}
</script>

<svelte:head><title>Journal des connexions — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Journal des connexions</h1>
		<p>Chaque tentative de connexion à la console, au SSO (Mon espace) et aux applications, avec la méthode utilisée et la raison d’un échec.</p>
	</div>
</div>

{#if summary}
	<div class="grid-kpi" style="margin-bottom: 20px">
		<div class="card pad kpi">
			<div class="muted small">Connexions réussies · 24 h</div>
			<div class="num">{summary.success}</div>
		</div>
		<div class="card pad kpi">
			<div class="muted small">Échecs · 24 h</div>
			<div class="num" class:bad={summary.failure > 0}>{summary.failure}</div>
		</div>
		<div class="card pad kpi">
			<div class="muted small">Échecs répétés (3 ou plus, même nom et même adresse)</div>
			<div class="num" class:bad={summary.repeated.length > 0}>{summary.repeated.length}</div>
		</div>
	</div>
	{#if summary.repeated.length > 0}
		<section class="card pad stack" style="margin-bottom: 20px">
			<h2>⚠ Échecs répétés depuis 24 h</h2>
			<p class="muted small">
				Un nom essayé plusieurs fois depuis la même adresse : erreur de saisie, ancien mot de passe dans un appareil, ou essai de mots de passe.
				La console et le SSO limitent ces essais d’eux-mêmes (délai croissant, puis blocage de la source pour la console).
			</p>
			<table class="t small">
				<thead><tr><th>Nom saisi</th><th>Adresse IP</th><th>Échecs</th><th class="hide-m">Dernier</th><th></th></tr></thead>
				<tbody>
					{#each summary.repeated as r (r.account + r.ip)}
						<tr>
							<td><b>{r.account}</b></td>
							<td class="mono">{r.ip || '—'}</td>
							<td><span class="chip bad">{r.failures}</span></td>
							<td class="hide-m">{relative(r.last_at)}</td>
							<td style="text-align: right"><button type="button" class="lnk" onclick={() => pick(r.account)}>Voir les essais</button></td>
						</tr>
					{/each}
				</tbody>
			</table>
		</section>
	{/if}
{/if}

<div class="row tools">
	<div class="pills" role="tablist" aria-label="Résultat">
		{#each outcomes as [k, label] (k)}
			<button type="button" role="tab" aria-selected={outcome === k} class="pill" class:on={outcome === k} onclick={() => (outcome = k)}>{label}</button>
		{/each}
	</div>
	<div class="row" style="gap: 8px; flex-wrap: wrap">
		<input class="inp search" placeholder="Rechercher (compte, adresse IP, application)…" bind:value={q} aria-label="Rechercher" />
		<select class="inp" style="width: auto" bind:value={source} aria-label="Source">
			<option value="">Toutes les sources</option>
			<option value="console">Console LibreDS</option>
			<option value="sso">SSO · Mon espace</option>
			<option value="app">Applications</option>
		</select>
		<select class="inp" style="width: auto" bind:value={period} aria-label="Période">
			{#each periods as [k, label] (k)}<option value={k}>{label}</option>{/each}
		</select>
	</div>
</div>

{#if error}<div class="alert error">{error}</div>{/if}

<section class="card" style="overflow-x: auto">
	<table class="t">
		<thead>
			<tr><th>Quand</th><th>Compte</th><th class="hide-m">Où</th><th class="hide-m">Adresse IP · client</th><th>Résultat</th><th class="hide-m">Méthode</th><th class="hide-m">Accès conditionnel</th></tr>
		</thead>
		<tbody>
			{#each list as e (e.id)}
				<tr>
					<td class="small" style="white-space: nowrap" title={formatDate(e.occurred_at)}>{relative(e.occurred_at)}</td>
					<td>
						<b>{e.account || '—'}</b>
						<div class="muted small only-m">{where(e)}</div>
					</td>
					<td class="hide-m">{where(e)}</td>
					<td class="hide-m small" title={e.user_agent ?? ''}>
						<span class="mono">{e.ip || '—'}</span>{#if e.user_agent}<span class="muted">{' · '}{describeAgent(e.user_agent)}</span>{/if}
					</td>
					<td>
						{#if e.outcome === 'success'}
							<span class="chip ok">Réussie</span>
						{:else}
							<span class="chip bad">Échec</span>
							{#if reason(e)}<div class="muted small reason">{reason(e)}</div>{/if}
						{/if}
					</td>
					<td class="hide-m small">{methods(e) || '—'}</td>
					<td class="hide-m small ca">
						{#each rules(e) as r (r.name)}<div class="rule"><div>{r.name}</div><span class="chip {r.chip}">{r.text}</span></div>{:else}<span class="muted">—</span>{/each}
					</td>
				</tr>
			{:else}
				<tr><td colspan="7" class="muted">{loading ? 'Chargement…' : 'Aucune connexion pour ces critères.'}</td></tr>
			{/each}
		</tbody>
	</table>
	{#if nextBefore}
		<div style="padding: 12px 16px"><button type="button" class="btn sm" onclick={() => load(true)}>Charger plus</button></div>
	{/if}
</section>
<p class="muted small" style="margin-top: 12px">
	Les connexions sont lues dans le journal d’audit (actions <span class="mono">auth.login</span>, <span class="mono">sso.sign_in</span>,
	<span class="mono">sso.app_access</span>) : elles y restent aussi longtemps que lui.
</p>

<style>
	.tools { margin: 0 0 14px; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
	.pills { display: flex; flex-wrap: wrap; gap: 6px; }
	.pill { font: inherit; font-size: 13px; border: 1px solid var(--border); background: var(--surface); border-radius: 999px; padding: 5px 12px; cursor: pointer; color: var(--text); }
	.pill.on { background: var(--accent-bg); border-color: #c7d2fe; color: var(--link); font-weight: 600; }
	.search { flex: 1 1 240px; width: 280px; }
	.kpi .num { font-size: 28px; font-weight: 700; margin-top: 4px; }
	.kpi .num.bad { color: var(--danger); }
	.reason { margin-top: 2px; max-width: 260px; }
	.ca { max-width: 300px; }
	.ca .chip { white-space: normal; display: inline-block; margin: 2px 0 0; }
	.ca .rule + .rule { margin-top: 6px; }
	.only-m { display: none; }
	@media (max-width: 760px) {
		.only-m { display: block; }
	}
</style>
