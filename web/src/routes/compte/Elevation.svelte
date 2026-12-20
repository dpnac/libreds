<script lang="ts">
	// Mon espace: ask for a temporary elevation under a rule the account is
	// eligible for, follow the requests, withdraw one or end it early.
	// Nothing shows for an account no rule names.
	import { onMount, tick } from 'svelte';
	import { api, type EligibleRule, type Elevation } from '#lib/api.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import { elevationDetail, elevationStatuses, formatDate } from '#lib/i18n.ts';

	let rules = $state<EligibleRule[]>([]);
	let requests = $state<Elevation[]>([]);
	let supported = $state(true);
	let loaded = $state(false);
	let error = $state('');
	let ruleId = $state('');
	let hours = $state(1);
	let reason = $state('');
	let busy = $state(false);
	let showAll = $state(false);

	async function load() {
		try {
			const r = await api<{ rules: EligibleRule[] | null; requests: Elevation[] | null; supported: boolean }>('GET', '/account/elevations');
			rules = r.rules ?? [];
			requests = r.requests ?? [];
			supported = r.supported;
			if (!rules.some((x) => x.id === ruleId)) ruleId = rules[0]?.id ?? '';
		} catch {
			rules = [];
			requests = [];
		}
		loaded = true;
	}
	onMount(() => {
		load().then(async () => {
			// Reached by /compte#elevation: the section appears after the page.
			if (location.hash === '#elevation') {
				await tick();
				document.getElementById('elevation')?.scrollIntoView({ block: 'start' });
			}
		});
		// The decision shows up without reloading.
		const t = setInterval(() => {
			if (requests.some((r) => r.status === 'pending' || r.status === 'active')) load();
		}, 30000);
		return () => clearInterval(t);
	});

	const rule = $derived(rules.find((r) => r.id === ruleId));
	const maxHours = $derived(rule?.max_hours ?? 1);
	$effect(() => {
		if (hours > maxHours) hours = maxHours;
	});
	const open = (r: EligibleRule) => requests.find((x) => x.rule_id === r.id && (x.status === 'pending' || x.status === 'active'));
	const shown = $derived(showAll ? requests : requests.slice(0, 5));
	const where = (r: { all_hosts: boolean; hosts: number | string[] }) => {
		if (r.all_hosts) return 'tous les ordinateurs de la règle';
		const n = typeof r.hosts === 'number' ? r.hosts : r.hosts.length;
		return n === 1 ? '1 ordinateur' : `${n} ordinateurs`;
	};

	async function ask(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		error = '';
		try {
			await api('POST', '/account/elevations', { rule_id: ruleId, hours: Number(hours), reason: reason.trim() });
			reason = '';
			await load();
		} catch (err) {
			error = dirErrorText(err);
		} finally {
			busy = false;
		}
	}
	async function cancel(r: Elevation) {
		const q = r.status === 'active' ? `Mettre fin maintenant à l’élévation « ${r.rule_name} » ?` : `Retirer la demande « ${r.rule_name} » ?`;
		if (!window.confirm(q)) return;
		error = '';
		try {
			await api('POST', `/account/elevations/${r.id}/cancel`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
</script>

{#if loaded && (rules.length > 0 || requests.length > 0)}
	<section class="card pad stack wide" aria-label="Élévation temporaire" id="elevation">
		<div>
			<h2>Élévation temporaire</h2>
			<p class="muted small">
				Demandez des droits d’administrateur pour quelques heures : <code>sudo</code> sur les serveurs Linux, administrateur local sous
				Windows. Un approbateur reçoit votre demande ; la durée court à partir de son approbation. Sous Windows, fermez puis rouvrez votre
				session une fois la demande approuvée.
			</p>
		</div>

		{#if !supported}
			<div class="alert warn small">Votre identifiant contient des caractères que sudo et Windows n’acceptent pas ici : contactez le support.</div>
		{:else if rules.length > 0}
			<form class="ask" onsubmit={ask}>
				<label class="field"
					>Droit demandé
					<select class="inp" bind:value={ruleId}>
						{#each rules as r (r.id)}<option value={r.id}>{r.name} — {where(r)}</option>{/each}
					</select>
				</label>
				<label class="field"
					>Durée
					<select class="inp" bind:value={hours}>
						{#each Array.from({ length: maxHours }, (_, i) => i + 1) as h (h)}<option value={h}>{h} h</option>{/each}
					</select>
				</label>
				<label class="field reason"
					>Motif <span class="muted small">(lu par l’approbateur, gardé dans le journal)</span>
					<input class="inp" bind:value={reason} maxlength="500" placeholder="Mise à jour du noyau, ticket 1234" required />
				</label>
				{#if rule?.description}<p class="muted small full">{rule.description}</p>{/if}
				{#if rule && open(rule)}
					<p class="muted small full">Une demande pour ce droit est déjà {open(rule)?.status === 'active' ? 'en cours' : 'en attente'}.</p>
				{/if}
				<div class="full">
					<button type="submit" class="btnp" disabled={busy || !ruleId || !reason.trim() || (rule && !!open(rule))}>Demander</button>
				</div>
			</form>
		{/if}
		{#if error}<div class="alert error">{error}</div>{/if}

		{#if requests.length}
			<ul class="reqs">
				{#each shown as r (r.id)}
					{@const st = elevationStatuses[r.status]}
					<li>
						<div class="line">
							<b>{r.rule_name}</b>
							<span class="chip {st?.chip ?? ''}">{st?.label ?? r.status}</span>
							<span class="muted small">{r.hours} h · demandée le {formatDate(r.created_at)}</span>
							<span class="act">
								{#if r.status === 'pending'}
									<button type="button" class="lnk" onclick={() => cancel(r)}>Retirer</button>
								{:else if r.status === 'active'}
									<button type="button" class="lnk" onclick={() => cancel(r)}>Terminer maintenant</button>
								{/if}
							</span>
						</div>
						<div class="muted small">{where(r)}{r.no_password ? ' · sudo sans mot de passe' : ''} · {elevationDetail(r)}</div>
						<div class="why small">Motif : {r.reason}</div>
						{#if r.note}<div class="why small muted">Commentaire : {r.note}</div>{/if}
					</li>
				{/each}
			</ul>
			{#if requests.length > 5}
				<button type="button" class="lnk small" onclick={() => (showAll = !showAll)}>{showAll ? 'Moins' : `Voir les ${requests.length} demandes`}</button>
			{/if}
		{/if}
	</section>
{/if}

<style>
	.ask { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); gap: 10px 12px; align-items: end; }
	.ask .reason, .ask .full { grid-column: 1 / -1; }
	.ask p { margin: 0; }
	.wide { grid-column: 1 / -1; }
	.reqs { list-style: none; margin: 0; padding: 0; }
	.reqs li { padding: 10px 0; border-top: 1px solid var(--line); display: grid; gap: 3px; }
	.line { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 10px; }
	.act { margin-left: auto; }
	.why { overflow-wrap: anywhere; }
	@media (max-width: 640px) {
		.ask { grid-template-columns: 1fr; }
	}
</style>
