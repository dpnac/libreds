<script lang="ts">
	// Password policies applied by Samba AD: the domain's, and fine-grained
	// policies (PSO) for global security groups.
	import { onMount } from 'svelte';
	import { ApiError, api, type DirGroup, type FineGrainedPolicy, type PasswordPolicies, type PasswordPolicy } from '#lib/api.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import Modal from '#lib/components/Modal.svelte';

	type Values = Pick<
		PasswordPolicy,
		'min_length' | 'complexity' | 'history' | 'max_age_days' | 'min_age_days' | 'lockout_threshold' | 'lockout_minutes' | 'observation_minutes'
	>;

	let data = $state<PasswordPolicies | null>(null);
	let error = $state('');
	let busy = $state(false);
	const canWrite = $derived(can('settings.write'));

	const values = (p: PasswordPolicy): Values => ({
		min_length: p.min_length,
		complexity: p.complexity,
		history: p.history,
		max_age_days: p.max_age_days,
		min_age_days: p.min_age_days,
		lockout_threshold: p.lockout_threshold,
		lockout_minutes: p.lockout_minutes,
		observation_minutes: p.observation_minutes
	});
	const numbers = (v: Values): Values => ({
		...v,
		min_length: Number(v.min_length),
		history: Number(v.history),
		max_age_days: Number(v.max_age_days),
		min_age_days: Number(v.min_age_days),
		lockout_threshold: Number(v.lockout_threshold),
		lockout_minutes: Number(v.lockout_minutes),
		observation_minutes: Number(v.observation_minutes)
	});

	// Domain policy form.
	let dom = $state<Values | null>(null);
	let domErr = $state<Record<string, string>>({});

	async function load() {
		try {
			data = await api<PasswordPolicies>('GET', '/password-policy');
			dom = values(data.domain);
			error = '';
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	onMount(load);

	const domDirty = $derived(
		!!data && !!dom && JSON.stringify(numbers(dom)) !== JSON.stringify(values(data.domain))
	);

	// Field errors returned by the server, in French.
	function fieldText(code: string): string {
		switch (code) {
			case 'out_of_range':
				return 'valeur hors limites';
			case 'not_below_max_age':
				return 'doit être inférieur à l’expiration';
			case 'above_lockout':
				return 'ne peut pas dépasser la durée du verrouillage';
			case 'required':
				return 'choisissez au moins un groupe';
			case 'not_found':
				return 'groupe introuvable';
			case 'not_global_security':
				return 'seuls les groupes de sécurité globaux sont acceptés';
			case 'invalid':
				return 'nom invalide (64 caractères au plus, sans " / \\ [ ] : ; | = , + * ? < > #)';
			case 'taken':
				return 'une politique porte déjà ce nom';
			default:
				return code;
		}
	}
	function fieldsOf(err: unknown): Record<string, string> | null {
		if (err instanceof ApiError && err.code === 'validation_failed') return (err.details?.fields ?? {}) as Record<string, string>;
		return null;
	}

	async function saveDomain(e: SubmitEvent) {
		e.preventDefault();
		if (!dom) return;
		busy = true;
		try {
			const p = await api<PasswordPolicy>('PUT', '/password-policy', numbers(dom));
			if (data) data.domain = p;
			dom = values(p);
			domErr = {};
			error = '';
			toast('Politique du domaine enregistrée');
		} catch (err) {
			const f = fieldsOf(err);
			if (f) domErr = f;
			else error = dirErrorText(err);
		} finally {
			busy = false;
		}
	}

	// Display.
	const days = (n: number) => (n === 0 ? 'Jamais' : n === 1 ? '1 jour' : `${n} jours`);
	function lockText(p: PasswordPolicy) {
		if (p.lockout_threshold === 0) return 'Désactivé';
		const dur = p.lockout_minutes === 0 ? 'jusqu’au déblocage' : `${p.lockout_minutes} min`;
		return `${p.lockout_threshold} échecs en ${p.observation_minutes} min → ${dur}`;
	}
	const historyText = (n: number) => (n === 0 ? 'Aucun' : `${n} derniers`);

	// Fine-grained policy editor.
	let open = $state(false);
	let edit = $state<FineGrainedPolicy | null>(null);
	let fName = $state('');
	let fPrecedence = $state(10);
	let fGroups = $state<string[]>([]);
	let fVals = $state<Values | null>(null);
	let fErr = $state<Record<string, string>>({});
	let fError = $state('');
	let gQuery = $state('');
	let groups = $state<DirGroup[]>([]);

	async function openEditor(p: FineGrainedPolicy | null) {
		if (!data) return;
		edit = p;
		fName = p?.name ?? '';
		fPrecedence = p?.precedence ?? (data.fine_grained.length ? Math.max(...data.fine_grained.map((x) => x.precedence)) + 10 : 10);
		fGroups = p ? p.groups.map((g) => g.id) : [];
		fVals = values(p ?? { ...data.domain, min_length: Math.max(data.domain.min_length, 14) });
		fErr = {};
		fError = '';
		gQuery = '';
		open = true;
		if (groups.length === 0) {
			try {
				const g = await api<{ groups: DirGroup[] | null }>('GET', '/groups');
				groups = (g.groups ?? [])
					.filter((x) => x.type === 'security' && x.scope === 'global')
					.sort((a, b) => a.name.localeCompare(b.name, 'fr'));
			} catch (err) {
				fError = dirErrorText(err);
			}
		}
	}
	const shownGroups = $derived.by(() => {
		const q = gQuery.trim().toLowerCase();
		return q ? groups.filter((g) => g.name.toLowerCase().includes(q) || fGroups.includes(g.id)) : groups;
	});

	async function saveFine(e: SubmitEvent) {
		e.preventDefault();
		if (!fVals) return;
		busy = true;
		fError = '';
		const body = { ...numbers(fVals), name: fName.trim(), precedence: Number(fPrecedence), groups: fGroups };
		try {
			if (edit) await api('PUT', `/password-policy/fine-grained/${edit.id}`, body);
			else await api('POST', '/password-policy/fine-grained', body);
			toast(`Politique « ${edit?.name ?? body.name} » enregistrée`);
			open = false;
			await load();
		} catch (err) {
			const f = fieldsOf(err);
			if (f) fErr = f;
			else fError = dirErrorText(err);
		} finally {
			busy = false;
		}
	}

	async function remove(p: FineGrainedPolicy) {
		if (!window.confirm(`Supprimer la politique « ${p.name} » ? Ses membres suivront de nouveau la politique du domaine (ou une autre politique affinée).`)) return;
		try {
			await api('DELETE', `/password-policy/fine-grained/${p.id}`);
			toast(`Politique « ${p.name} » supprimée`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
</script>

{#snippet policyFields(v: Values, errs: Record<string, string>, disabled: boolean)}
	<div class="g2">
		<label class="field">
			Longueur minimale
			<input class="inp" type="number" min={data?.limits.min_length ?? 7} max={data?.limits.max_length ?? 64} inputmode="numeric" bind:value={v.min_length} {disabled} />
			{#if errs.min_length}<span class="ferr">{fieldText(errs.min_length)} ({data?.limits.min_length ?? 7} à {data?.limits.max_length ?? 64})</span>{/if}
		</label>
		<label class="field">
			Historique
			<input class="inp" type="number" min="0" max="24" inputmode="numeric" bind:value={v.history} {disabled} />
			<span class="muted small">anciens mots de passe refusés (0 à 24)</span>
			{#if errs.history}<span class="ferr">{fieldText(errs.history)}</span>{/if}
		</label>
		<label class="field">
			Expiration (jours)
			<input class="inp" type="number" min="0" max="999" inputmode="numeric" bind:value={v.max_age_days} {disabled} />
			<span class="muted small">0 : n’expire jamais</span>
			{#if errs.max_age_days}<span class="ferr">{fieldText(errs.max_age_days)}</span>{/if}
		</label>
		<label class="field">
			Âge minimal (jours)
			<input class="inp" type="number" min="0" max="998" inputmode="numeric" bind:value={v.min_age_days} {disabled} />
			<span class="muted small">avant de pouvoir le changer de nouveau</span>
			{#if errs.min_age_days}<span class="ferr">{fieldText(errs.min_age_days)}</span>{/if}
		</label>
		<label class="check span2">
			<input type="checkbox" bind:checked={v.complexity} {disabled} />
			<span>Complexité : 3 types de caractères sur 4 (majuscules, minuscules, chiffres, symboles), sans le nom du compte</span>
		</label>
	</div>
	<fieldset class="box">
		<legend>Verrouillage des comptes</legend>
		<div class="g3">
			<label class="field">
				Après
				<span class="unit"><input class="inp" type="number" min="0" max="999" inputmode="numeric" bind:value={v.lockout_threshold} {disabled} /> <span class="u">échecs</span></span>
				{#if errs.lockout_threshold}<span class="ferr">{fieldText(errs.lockout_threshold)}</span>{/if}
			</label>
			<label class="field">
				Comptés sur
				<span class="unit"><input class="inp" type="number" min="1" max="99999" inputmode="numeric" bind:value={v.observation_minutes} {disabled} /> <span class="u">min</span></span>
				{#if errs.observation_minutes}<span class="ferr">{fieldText(errs.observation_minutes)}</span>{/if}
			</label>
			<label class="field">
				Pendant
				<span class="unit"><input class="inp" type="number" min="0" max="99999" inputmode="numeric" bind:value={v.lockout_minutes} {disabled} /> <span class="u">min</span></span>
				{#if errs.lockout_minutes}<span class="ferr">{fieldText(errs.lockout_minutes)}</span>{/if}
			</label>
		</div>
		<span class="muted small">
			{#if Number(v.lockout_threshold) === 0}
				0 échec : aucun verrouillage.
			{:else if Number(v.lockout_minutes) === 0}
				Durée 0 : le compte reste verrouillé jusqu’à ce qu’un administrateur le déverrouille (page Utilisateurs).
			{:else}
				Le compte se déverrouille seul à l’issue de la durée ; un administrateur peut le déverrouiller avant.
			{/if}
		</span>
	</fieldset>
{/snippet}

<svelte:head><title>Mots de passe — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Politiques / Mots de passe</div>
		<h1>Mots de passe</h1>
		<p>
			Politique du domaine et politiques affinées (PSO) par groupe, appliquées par Samba AD aux comptes de l’annuaire : à chaque mot de passe
			défini ou changé, et au verrouillage après des échecs.
		</p>
	</div>
	{#if canWrite && data}<button type="button" class="btnp" onclick={() => openEditor(null)}>+ Politique affinée</button>{/if}
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

{#if data && dom}
	<div class="cols">
		<section class="card pad stack main">
			<h2>Politique du domaine</h2>
			<form class="stack" novalidate onsubmit={saveDomain}>
				{@render policyFields(dom, domErr, !canWrite)}
				{#if canWrite}
					<div class="actions">
						<span class="muted small grow">S’applique aux comptes qu’aucune politique affinée ne vise.</span>
						<button type="button" class="btn" disabled={busy || !domDirty} onclick={() => { if (data) dom = values(data.domain); domErr = {}; }}>Annuler</button>
						<button type="submit" class="btnp" disabled={busy || !domDirty}>Enregistrer</button>
					</div>
				{/if}
			</form>
		</section>

		<section class="card pad stack side">
			<h2>Toujours appliqué</h2>
			<ul class="facts">
				<li>
					<b>Mots de passe temporaires</b><span class="muted small"
						>Générés à la création ou à la réinitialisation d’un compte, assez longs pour toute politique, et à changer à la première connexion.</span
					>
				</li>
				<li>
					<b>Changements à venir</b><span class="muted small"
						>Une nouvelle règle vaut pour les mots de passe définis ensuite ; les mots de passe actuels restent valables jusqu’à leur
						expiration.</span
					>
				</li>
				<li>
					<b>Mots de passe d’application</b><span class="muted small">Générés par LibreDS, hors de ces politiques.</span>
				</li>
				<li>
					<b>Administrateurs de la console</b><span class="muted small"
						>Comptes propres à LibreDS : leur mot de passe suit la règle de la console (longueur réglée par <span class="mono">auth.min_password_length</span>, 4 types de caractères), pas celle du domaine.</span
					>
				</li>
			</ul>
		</section>
	</div>

	<section class="card" style="margin-top: 20px">
		<div class="table-head">
			<h2>Politiques affinées (PSO)</h2>
			<p class="muted small" style="margin: 4px 0 12px">
				Elles remplacent la politique du domaine pour les membres de groupes de sécurité globaux. Si plusieurs s’appliquent à un compte, celle
				dont la priorité est la plus basse l’emporte.
			</p>
		</div>
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 820px">
				<thead>
					<tr>
						<th>Politique</th>
						<th>S’applique à</th>
						<th>Priorité</th>
						<th>Longueur min.</th>
						<th>Expiration</th>
						<th>Verrouillage</th>
						<th>Historique</th>
						{#if canWrite}<th></th>{/if}
					</tr>
				</thead>
				<tbody>
					{#each data.fine_grained as p (p.id)}
						<tr>
							<td><b>{p.name}</b>{#if p.complexity}<div class="muted small">complexité exigée</div>{/if}</td>
							<td>
								{p.groups.map((g) => g.name).join(', ') || '—'}
								{#if p.others}<div class="muted small">+ {p.others} hors LibreDS</div>{/if}
							</td>
							<td>{p.precedence}</td>
							<td>{p.min_length}</td>
							<td>{days(p.max_age_days)}</td>
							<td class="small">{lockText(p)}</td>
							<td>{historyText(p.history)}</td>
							{#if canWrite}
								<td style="text-align: right; white-space: nowrap">
									<button type="button" class="lnk" onclick={() => openEditor(p)}>Modifier</button> ·
									<button type="button" class="lnk bad-t" onclick={() => remove(p)}>Supprimer</button>
								</td>
							{/if}
						</tr>
					{:else}
						<tr><td colspan="8" class="muted small">Aucune politique affinée : la politique du domaine s’applique à tous les comptes.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/if}

{#if open && fVals}
	<Modal title={edit ? `Modifier « ${edit.name} »` : 'Nouvelle politique affinée'} onclose={() => (open = false)}>
		<form class="stack" novalidate onsubmit={saveFine}>
			<div class="g2">
				<label class="field">
					Nom
					<input class="inp" bind:value={fName} maxlength="64" placeholder="Administrateurs" disabled={!!edit} />
					{#if fErr.name}<span class="ferr">{fieldText(fErr.name)}</span>{/if}
				</label>
				<label class="field">
					Priorité
					<input class="inp" type="number" min="1" max="9999" inputmode="numeric" bind:value={fPrecedence} />
					<span class="muted small">la plus basse l’emporte</span>
					{#if fErr.precedence}<span class="ferr">{fieldText(fErr.precedence)} (1 à 9999)</span>{/if}
				</label>
			</div>
			<fieldset class="box">
				<legend>Groupes de sécurité globaux</legend>
				<input class="inp" type="search" placeholder="Rechercher un groupe…" aria-label="Rechercher un groupe" bind:value={gQuery} />
				<div class="list">
					{#each shownGroups as g (g.id)}
						<label class="row"><input type="checkbox" value={g.id} bind:group={fGroups} /> {g.name}{#if g.description}<span class="muted small"> — {g.description}</span>{/if}</label>
					{:else}
						<span class="muted small">Aucun groupe de sécurité global.</span>
					{/each}
				</div>
				{#if fErr.groups}<span class="ferr">{fieldText(fErr.groups)}</span>{/if}
			</fieldset>
			{@render policyFields(fVals, fErr, false)}
			{#if fError}<div class="alert error">{fError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (open = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={busy || !fName.trim() || fGroups.length === 0}>Enregistrer</button>
			</div>
		</form>
	</Modal>
{/if}

<style>
	.cols { display: flex; flex-wrap: wrap; gap: 20px; align-items: flex-start; }
	.main { flex: 3 1 480px; min-width: 0; }
	.side { flex: 2 1 280px; min-width: 0; }
	.g2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
	.g3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
	.span2 { grid-column: 1 / -1; }
	.ferr { color: var(--danger); font-size: 12px; font-weight: 400; }
	.check { display: flex; align-items: flex-start; gap: 8px; font-size: 14px; }
	.check input { margin-top: 3px; flex: none; }
	.table-head { padding: 18px 20px 0; }
	.unit { display: flex; align-items: center; gap: 6px; font-weight: 400; }
	.unit .inp { min-width: 0; flex: 1 1 auto; }
	.unit .u { flex: none; width: 3.2em; }
	.box { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin: 0; display: grid; gap: 8px; font-size: 13px; }
	.box legend { padding: 0 4px; font-weight: 500; }
	.list { max-height: 200px; overflow-y: auto; display: grid; gap: 4px; }
	.actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; border-top: 1px solid var(--line); padding-top: 12px; }
	.grow { flex: 1 1 220px; }
	.facts { list-style: none; margin: 0; padding: 0; }
	.facts li { display: grid; gap: 2px; padding: 8px 0; border-bottom: 1px solid var(--line); font-size: 14px; }
	.facts li:last-child { border-bottom: 0; }
	.bad-t { color: var(--danger); }
	@media (max-width: 760px) {
		.g2, .g3 { grid-template-columns: minmax(0, 1fr); }
		.actions button { flex: 1 1 auto; }
	}
</style>
