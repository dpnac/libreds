<script lang="ts">
	// Automatic membership: one rule per group, built from directory
	// attributes and OUs; the rule adds and removes the members itself.
	import { onMount } from 'svelte';
	import {
		api,
		ApiError,
		type AutoGroupAttribute,
		type AutoGroupCondition,
		type AutoGroupOperator,
		type AutoGroupResult,
		type AutoGroupRule,
		type DirGroup,
		type DirOU,
		type DirUser
	} from '#lib/api.ts';
	import { auth, can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { dirErrorText, ouPath, ouTree } from '#lib/directory.ts';
	import { autoAttributes, autoOperators, autoOperatorsFor, autoStates, autoSyncErrors, formatDate, relative } from '#lib/i18n.ts';
	import Modal from '#lib/components/Modal.svelte';

	let rules = $state<AutoGroupRule[] | null>(null);
	let groups = $state<DirGroup[]>([]);
	let ous = $state<DirOU[]>([]);
	let users = $state<DirUser[]>([]);
	let error = $state('');
	let notReady = $state(false);
	const canWrite = $derived(can('groups.write'));

	const org = $derived(auth.session?.organization);
	const base = $derived(org ? org.ad_domain.split('.').map((p) => 'DC=' + p).join(',') : '');
	const tree = $derived(ouTree(ous, base));

	async function load() {
		error = '';
		try {
			const [r, g, o, u] = await Promise.all([
				api<{ rules: AutoGroupRule[] | null }>('GET', '/auto-groups'),
				api<{ groups: DirGroup[] | null }>('GET', '/groups'),
				api<{ ous: DirOU[] | null }>('GET', '/ous'),
				api<{ users: DirUser[] | null }>('GET', '/users').catch(() => ({ users: [] }))
			]);
			rules = (r.rules ?? []).sort((a, b) => a.group_name.localeCompare(b.group_name, 'fr'));
			groups = (g.groups ?? []).sort((a, b) => a.name.localeCompare(b.name, 'fr'));
			ous = o.ous ?? [];
			users = u.users ?? [];
			notReady = false;
		} catch (err) {
			if (err instanceof ApiError && err.code === 'directory_not_ready') notReady = true;
			else error = dirErrorText(err);
		}
	}
	onMount(load);

	// ------------------------------------------------------- summaries
	const ouName = (id: string) => {
		const o = ous.find((x) => x.id.toLowerCase() === id);
		return o ? ouPath(o.dn, base) || o.name : 'OU introuvable';
	};
	function valueText(c: AutoGroupCondition): string {
		if (c.attribute === 'ou') return c.values.map((v) => `« ${ouName(v)} »`).join(', ');
		if (c.attribute === 'state') return c.values.map((v) => autoStates[v] ?? v).join(', ');
		return c.values.map((v) => `« ${v} »`).join(', ');
	}
	function conditionText(c: AutoGroupCondition): string {
		const a = autoAttributes[c.attribute] ?? c.attribute;
		if (c.attribute === 'state') return `${a} : ${valueText(c)}`;
		const op = autoOperators[c.operator] ?? c.operator;
		return c.operator === 'empty' || c.operator === 'not_empty' ? `${a} ${op}` : `${a} ${op} ${valueText(c)}`;
	}
	const joinWord = (r: { match: string }) => (r.match === 'any' ? 'ou' : 'et');

	// Values already used in the directory, offered while typing.
	const suggestions = $derived.by(() => {
		const out: Record<string, string[]> = {};
		const pick: Record<string, (u: DirUser) => string | undefined> = {
			department: (u) => u.department,
			title: (u) => u.title,
			company: (u) => u.company,
			office: (u) => u.office,
			city: (u) => u.city,
			country: (u) => u.country,
			employee_type: (u) => u.employee_type,
			mail_domain: (u) => (u.mail.includes('@') ? u.mail.split('@')[1].toLowerCase() : '')
		};
		for (const [k, f] of Object.entries(pick)) {
			const set = new Set<string>();
			for (const u of users) {
				const v = f(u)?.trim();
				if (v) set.add(v);
			}
			out[k] = [...set].sort((a, b) => a.localeCompare(b, 'fr')).slice(0, 200);
		}
		return out;
	});

	// ------------------------------------------------------- editor
	interface Row {
		attribute: AutoGroupAttribute;
		operator: AutoGroupOperator;
		value: string;
		list: string;
		ous: string[];
		state: string;
	}
	const kindOf = (a: string) => (a === 'ou' || a === 'state' || a === 'mail_domain' ? a : 'text');
	const opsOf = (a: string) => autoOperatorsFor[kindOf(a)];
	const isList = (op: string) => op === 'in' || op === 'not_in';
	const noValue = (op: string) => op === 'empty' || op === 'not_empty';
	const newRow = (): Row => ({ attribute: 'department', operator: 'equals', value: '', list: '', ous: [], state: 'enabled' });
	function toRow(c: AutoGroupCondition): Row {
		const r = newRow();
		r.attribute = c.attribute;
		r.operator = c.operator;
		if (c.attribute === 'ou') r.ous = [...c.values];
		else if (c.attribute === 'state') r.state = c.values[0] ?? 'enabled';
		else if (isList(c.operator)) r.list = c.values.join('\n');
		else r.value = c.values[0] ?? '';
		return r;
	}
	function toCondition(r: Row): AutoGroupCondition {
		let values: string[] = [];
		if (r.attribute === 'ou') values = r.ous;
		else if (r.attribute === 'state') values = [r.state];
		else if (isList(r.operator))
			values = r.list
				.split('\n')
				.map((x) => x.trim())
				.filter(Boolean);
		else if (!noValue(r.operator)) values = [r.value.trim()];
		return { attribute: r.attribute, operator: r.operator, values };
	}
	function rowReady(r: Row): boolean {
		const c = toCondition(r);
		return noValue(r.operator) || (c.values.length > 0 && c.values.every((v) => v !== ''));
	}

	let open = $state(false);
	let edit = $state<AutoGroupRule | null>(null);
	let fGroup = $state('');
	let fDescription = $state('');
	let fMatch = $state<'all' | 'any'>('all');
	let fEnabled = $state(true);
	let fRows = $state<Row[]>([]);
	let fError = $state('');
	let preview = $state<AutoGroupResult | null>(null);
	let previewError = $state('');
	let busy = $state(false);

	// Groups a rule can manage: not built-in, without a rule yet.
	const ruled = $derived(new Set((rules ?? []).map((r) => r.group_id.toLowerCase())));
	const candidates = $derived(groups.filter((g) => !g.builtin && !ruled.has(g.id.toLowerCase())));
	const conditions = $derived(fRows.map(toCondition));
	const valid = $derived(fGroup !== '' && fRows.length > 0 && fRows.every(rowReady));

	function openEditor(r: AutoGroupRule | null) {
		edit = r;
		fGroup = r?.group_id ?? '';
		fDescription = r?.description ?? '';
		fMatch = r?.match ?? 'all';
		fEnabled = r?.enabled ?? true;
		fRows = r ? r.conditions.map(toRow) : [newRow()];
		fError = '';
		preview = null;
		previewError = '';
		open = true;
	}
	function setAttribute(r: Row, a: AutoGroupAttribute) {
		r.attribute = a;
		const ops = opsOf(a);
		if (!ops.includes(r.operator)) r.operator = ops[0] as AutoGroupOperator;
		preview = null;
	}
	function removeRow(i: number) {
		fRows = fRows.filter((_, j) => j !== i);
		preview = null;
	}
	function toggleOU(r: Row, id: string, on: boolean) {
		id = id.toLowerCase();
		r.ous = on ? [...r.ous, id] : r.ous.filter((x) => x !== id);
		preview = null;
	}
	const condLabels = () => fRows.map((_, i) => `n° ${i + 1}`);

	async function runPreview() {
		previewError = '';
		busy = true;
		try {
			preview = await api<AutoGroupResult>('POST', '/auto-groups/preview', { group_id: fGroup, match: fMatch, conditions });
		} catch (err) {
			preview = null;
			previewError = dirErrorText(err, { conditions: condLabels() });
		} finally {
			busy = false;
		}
	}

	const changeText = (res: AutoGroupResult) =>
		res.added_count || res.removed_count ? `${res.added_count} ajouté(s), ${res.removed_count} retiré(s)` : 'aucun changement de membres';

	async function save(e: SubmitEvent) {
		e.preventDefault();
		fError = '';
		const body = { description: fDescription.trim(), match: fMatch, enabled: fEnabled, conditions };
		busy = true;
		try {
			const r = edit
				? await api<{ rule: AutoGroupRule; result?: AutoGroupResult }>('PATCH', `/auto-groups/${edit.group_id}`, body)
				: await api<{ rule: AutoGroupRule; result?: AutoGroupResult }>('POST', '/auto-groups', { ...body, group_id: fGroup });
			const res = r.result;
			toast(
				res && r.rule.enabled
					? res.error
						? `Règle de « ${r.rule.group_name} » enregistrée ; évaluation : ${autoSyncErrors[res.error] ?? res.error}`
						: `Règle de « ${r.rule.group_name} » appliquée : ${changeText(res)}`
					: `Règle de « ${r.rule.group_name} » enregistrée`
			);
			open = false;
			await load();
		} catch (err) {
			fError = dirErrorText(err, { conditions: condLabels() });
		} finally {
			busy = false;
		}
	}

	async function setEnabled(r: AutoGroupRule, enabled: boolean) {
		try {
			const out = await api<{ rule: AutoGroupRule; result?: AutoGroupResult }>('PATCH', `/auto-groups/${r.group_id}`, { enabled });
			toast(enabled ? `Règle de « ${r.group_name} » activée${out.result && !out.result.error ? ` : ${changeText(out.result)}` : ''}` : `Règle de « ${r.group_name} » désactivée : les membres restent, ajouts manuels possibles`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function syncRule(r: AutoGroupRule) {
		try {
			const res = await api<AutoGroupResult>('POST', `/auto-groups/${r.group_id}/sync`);
			if (res.error) error = `${r.group_name} : ${autoSyncErrors[res.error] ?? res.error}`;
			else toast(`« ${r.group_name} » réévalué : ${changeText(res)}`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function removeRule(r: AutoGroupRule) {
		if (!window.confirm(`Supprimer la règle du groupe « ${r.group_name} » ? Les membres actuels restent ; le groupe redevient modifiable à la main.`)) return;
		try {
			await api('DELETE', `/auto-groups/${r.group_id}`);
			toast(`Règle de « ${r.group_name} » supprimée`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
</script>

<svelte:head><title>Adhésion automatique — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Politiques / Adhésion automatique</div>
		<h1>Adhésion automatique</h1>
		<p>
			Des groupes dont LibreDS tient les membres à jour selon les attributs des comptes (service, fonction, société, bureau, ville…) ou leur unité
			d’organisation : un compte qui correspond est ajouté, un membre qui ne correspond plus est retiré. Évaluation à chaque changement d’un compte et
			toutes les 5 minutes.
		</p>
	</div>
	{#if canWrite && !notReady}
		<button type="button" class="btnp" onclick={() => openEditor(null)}>+ Nouvelle règle</button>
	{/if}
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}
{#if notReady}<div class="alert warn">L’annuaire n’est pas encore prêt.</div>{/if}

{#if rules}
	<section class="card">
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 860px">
				<thead>
					<tr><th>Groupe</th><th>Conditions</th><th>Membres</th><th>Dernière évaluation</th><th>Activée</th>{#if canWrite}<th></th>{/if}</tr>
				</thead>
				<tbody>
					{#each rules as r (r.group_id)}
						<tr class:off={!r.enabled}>
							<td>
								<a href="/groups?id={r.group_id}"><b>{r.group_name}</b></a>
								{#if r.description}<div class="muted small">{r.description}</div>{/if}
							</td>
							<td class="small conds">
								{#each r.conditions as c, i (i)}
									<div>{#if i > 0}<span class="muted">{joinWord(r)}</span>{' '}{/if}{conditionText(c)}</div>
								{/each}
							</td>
							<td>{#if r.members < 0}<span class="chip bad">Groupe supprimé</span>{:else}{r.members}{/if}</td>
							<td class="small">
								{#if r.last_run_at}
									<span title={formatDate(r.last_run_at)}>{relative(r.last_run_at)}</span>
									{#if r.last_added || r.last_removed}<div class="muted">+{r.last_added} · −{r.last_removed}</div>{/if}
								{:else}
									<span class="muted">jamais</span>
								{/if}
								{#if r.last_error}<div><span class="chip bad wrap" title={autoSyncErrors[r.last_error] ?? r.last_error}>{autoSyncErrors[r.last_error] ?? r.last_error}</span></div>{/if}
							</td>
							<td>
								{#if canWrite}
									<input type="checkbox" aria-label="Règle de « {r.group_name} » activée" checked={r.enabled} onchange={(e) => setEnabled(r, e.currentTarget.checked)} />
								{:else}
									<span class="chip {r.enabled ? 'ok' : ''}">{r.enabled ? 'Activée' : 'Désactivée'}</span>
								{/if}
							</td>
							{#if canWrite}
								<td style="text-align: right; white-space: nowrap">
									<button type="button" class="lnk" disabled={!r.enabled} onclick={() => syncRule(r)}>Réévaluer</button> ·
									<button type="button" class="lnk" onclick={() => openEditor(r)}>Modifier</button> ·
									<button type="button" class="lnk bad-t" onclick={() => removeRule(r)}>Supprimer</button>
								</td>
							{/if}
						</tr>
					{:else}
						<tr><td colspan="6" class="muted small">Aucune règle : les membres des groupes s’ajoutent à la main, depuis la page Groupes.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
	<p class="muted small" style="margin-top: 12px">
		Tant qu’une règle est activée, les membres du groupe ne se modifient pas à la main. Les groupes d’administration (Domain Admins…), les groupes intégrés
		et les groupes qui en sont membres ne peuvent pas être gérés par une règle. Les comptes intégrés et les boîtes partagées ne sont jamais ajoutés.
	</p>
{/if}

{#if open}
	<Modal title={edit ? `Règle du groupe « ${edit.group_name} »` : 'Nouvelle règle d’adhésion automatique'} wide onclose={() => (open = false)}>
		<form class="stack" onsubmit={save}>
			<div class="two">
				<label class="field"
					>Groupe
					{#if edit}
						<input class="inp" value={edit.group_name} disabled />
					{:else}
						<select class="inp" bind:value={fGroup} onchange={() => (preview = null)} required>
							<option value="" disabled>Choisir un groupe…</option>
							{#each candidates as g (g.id)}
								<option value={g.id}>{g.name}{g.type === 'distribution' ? ' (diffusion)' : ''}</option>
							{/each}
						</select>
					{/if}
				</label>
				<label class="field">Description<input class="inp" bind:value={fDescription} maxlength="500" placeholder="Tous les comptes du service Ventes" /></label>
			</div>
			<fieldset class="box">
				<legend>Conditions</legend>
				<div class="row" style="gap: 16px; flex-wrap: wrap">
					<label class="row"><input type="radio" name="match" value="all" bind:group={fMatch} onchange={() => (preview = null)} /> Toutes les conditions (ET)</label>
					<label class="row"><input type="radio" name="match" value="any" bind:group={fMatch} onchange={() => (preview = null)} /> Au moins une condition (OU)</label>
				</div>
				{#each fRows as r, i (i)}
					<div class="cond">
						<span class="muted small join">{i === 0 ? 'Si' : fMatch === 'any' ? 'ou' : 'et'}</span>
						<select class="inp" aria-label="Attribut de la condition {i + 1}" value={r.attribute} onchange={(e) => setAttribute(r, e.currentTarget.value as AutoGroupAttribute)}>
							{#each Object.entries(autoAttributes) as [k, label] (k)}<option value={k}>{label}</option>{/each}
						</select>
						{#if r.attribute === 'state'}
							<select class="inp" aria-label="État de la condition {i + 1}" bind:value={r.state} onchange={() => (preview = null)}>
								{#each Object.entries(autoStates) as [k, label] (k)}<option value={k}>est {label}</option>{/each}
							</select>
						{:else}
							<select class="inp" aria-label="Opérateur de la condition {i + 1}" bind:value={r.operator} onchange={() => (preview = null)}>
								{#each opsOf(r.attribute) as op (op)}<option value={op}>{autoOperators[op]}</option>{/each}
							</select>
						{/if}
						<button type="button" class="lnk bad-t" aria-label="Retirer la condition {i + 1}" disabled={fRows.length === 1} onclick={() => removeRow(i)}>Retirer</button>
						<div class="val">
							{#if r.attribute === 'ou'}
								<div class="list">
									{#each tree as { ou, depth } (ou.id)}
										<label class="row" style:padding-left="{depth * 16}px">
											<input type="checkbox" checked={r.ous.includes(ou.id.toLowerCase())} onchange={(e) => toggleOU(r, ou.id, e.currentTarget.checked)} />
											{ou.name}
										</label>
									{/each}
								</div>
							{:else if r.attribute === 'state' || noValue(r.operator)}
								<!-- no value -->
							{:else if isList(r.operator)}
								<textarea class="inp" rows="3" aria-label="Valeurs de la condition {i + 1}" placeholder="Une valeur par ligne" bind:value={r.list} oninput={() => (preview = null)}></textarea>
							{:else}
								<input
									class="inp"
									aria-label="Valeur de la condition {i + 1}"
									list="sugg-{r.attribute}"
									maxlength="256"
									placeholder={r.attribute === 'mail_domain' ? 'entreprise.fr' : ''}
									bind:value={r.value}
									oninput={() => (preview = null)}
								/>
							{/if}
						</div>
					</div>
				{/each}
				<div>
					<button type="button" class="btn" disabled={fRows.length >= 20} onclick={() => (fRows = [...fRows, newRow()])}>+ Ajouter une condition</button>
				</div>
				<p class="muted small" style="margin: 0">
					Comparaisons sans tenir compte des majuscules. « fait partie de » : une valeur par ligne. Un attribut absent vaut vide.
				</p>
			</fieldset>
			<label class="row" style="flex-wrap: nowrap; align-items: flex-start"><input type="checkbox" bind:checked={fEnabled} /> Règle activée : appliquer tout de suite, puis à chaque changement</label>

			<div class="row" style="gap: 8px; align-items: center">
				<button type="button" class="btn" disabled={!valid || busy} onclick={runPreview}>Aperçu</button>
				<span class="muted small">Calcule les changements sans rien modifier.</span>
			</div>
			{#if previewError}<div class="alert error">{previewError}</div>{/if}
			{#if preview}
				<div class="preview">
					{#if preview.error}
						<div class="alert warn">{autoSyncErrors[preview.error] ?? preview.error}</div>
					{/if}
					<div>
						<b>{preview.matching}</b> compte(s) correspondent ·
						<span class="ok-t">{preview.added_count} à ajouter</span> ·
						<span class="bad-t">{preview.removed_count} à retirer</span>
					</div>
					{#if preview.added?.length || preview.removed?.length}
						<div class="two">
							<div>
								<div class="muted small">Ajoutés</div>
								<ul class="names">
									{#each preview.added ?? [] as m (m.dn)}<li>{m.name}</li>{:else}<li class="muted">—</li>{/each}
								</ul>
								{#if preview.added_count > (preview.added?.length ?? 0)}<div class="muted small">… et {preview.added_count - (preview.added?.length ?? 0)} autres</div>{/if}
							</div>
							<div>
								<div class="muted small">Retirés</div>
								<ul class="names">
									{#each preview.removed ?? [] as m (m.dn)}<li>{m.name}{#if m.kind === 'other'}{' '}<span class="muted small">(groupe ou ordinateur)</span>{/if}</li>{:else}<li class="muted">—</li>{/each}
								</ul>
								{#if preview.removed_count > (preview.removed?.length ?? 0)}<div class="muted small">… et {preview.removed_count - (preview.removed?.length ?? 0)} autres</div>{/if}
							</div>
						</div>
					{/if}
				</div>
			{/if}

			{#if fError}<div class="alert error">{fError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (open = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!valid || busy}>Enregistrer</button>
			</div>
		</form>
	</Modal>
{/if}

{#each Object.entries(suggestions) as [k, vals] (k)}
	<datalist id="sugg-{k}">{#each vals as v (v)}<option value={v}></option>{/each}</datalist>
{/each}

<style>
	.box { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin: 0; display: grid; gap: 10px; font-size: 13px; min-width: 0; }
	.box legend { padding: 0 4px; font-weight: 500; }
	.two { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
	.cond { display: grid; grid-template-columns: 28px minmax(150px, 1fr) minmax(170px, 1.2fr) auto; gap: 8px; align-items: center; }
	.cond .val { grid-column: 2 / -1; }
	.cond .val:empty { display: none; }
	.join { text-align: right; }
	.list { max-height: 180px; overflow-y: auto; display: grid; gap: 4px; border: 1px solid var(--border); border-radius: 6px; padding: 6px 8px; }
	.preview { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; display: grid; gap: 8px; font-size: 13px; background: var(--surface-2, var(--bg)); }
	.names { margin: 4px 0 0; padding-left: 18px; max-height: 160px; overflow-y: auto; }
	.off td { opacity: 0.6; }
	.off td:nth-last-child(-n + 2) { opacity: 1; }
	.bad-t { color: var(--danger); }
	.conds { min-width: 280px; }
	.chip.wrap { white-space: normal; display: inline-block; border-radius: 6px; max-width: 260px; }
	.ok-t { color: var(--ok); }
	@media (max-width: 760px) {
		.two { grid-template-columns: 1fr; }
		.cond { grid-template-columns: 1fr; }
		.cond .val { grid-column: auto; }
		.join { text-align: left; }
	}
</style>
