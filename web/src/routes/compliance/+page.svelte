<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		ApiError,
		api,
		type AuditAnchor,
		type AuditProblem,
		type ComplianceOverview,
		type DeletedObject,
		type DirUser,
		type PrivacyRequest,
		type RecycleBin,
		type Retention
	} from '#lib/api.ts';
	import CodeInput from '#lib/components/CodeInput.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import { errorMessage, formatDate, relative } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';

	type Tab = 'chain' | 'retention' | 'requests';
	const initial = (typeof location !== 'undefined' ? location.hash.slice(1) : '') as Tab;
	let tab = $state<Tab>(['chain', 'retention', 'requests'].includes(initial) ? initial : 'chain');
	function show(t: Tab) {
		tab = t;
		history.replaceState(history.state, '', '#' + t);
	}

	let data = $state<ComplianceOverview | null>(null);
	let error = $state('');
	const canManage = $derived(can('privacy.manage'));
	const canSettings = $derived(can('settings.write'));

	async function load() {
		try {
			data = await api<ComplianceOverview>('GET', '/compliance');
			error = '';
		} catch (e) {
			error = errorMessage(e);
		}
	}
	$effect(() => {
		void load();
	});
	let timer: ReturnType<typeof setInterval> | undefined;
	$effect(() => {
		clearInterval(timer);
		if (data?.chain.verifying) timer = setInterval(load, 2000);
	});
	onDestroy(() => clearInterval(timer));

	// ------------------------------------------------------------ chain

	const problemText: Record<AuditProblem['kind'], string> = {
		gap: 'événement supprimé',
		altered: 'événement modifié',
		broken: 'maillon de la chaîne modifié',
		anchor_mismatch: 'point d’ancrage qui ne correspond plus à la chaîne',
		anchor_signature: 'signature d’un point d’ancrage invalide',
		head_mismatch: 'derniers événements supprimés',
		unsealed: 'événement hors de la chaîne',
		unexplained_erasure: 'effacement sans demande correspondante'
	};
	function problemLine(p: AuditProblem): string {
		let s = problemText[p.kind] ?? p.kind;
		if (p.seq) s = `Maillon ${p.seq} : ${s}`;
		if (p.event_id) s += ` (événement n° ${p.event_id})`;
		if (p.count) s += ` (${p.count})`;
		return s;
	}

	async function verify() {
		try {
			await api('POST', '/compliance/verify');
			toast('Vérification lancée');
			await load();
		} catch (e) {
			error = errorMessage(e);
		}
	}

	let anchors = $state<AuditAnchor[] | null>(null);
	async function loadAnchors() {
		try {
			anchors = (await api<{ anchors: AuditAnchor[] }>('GET', '/compliance/anchors')).anchors;
		} catch (e) {
			error = errorMessage(e);
		}
	}
	function copy(text: string, what: string) {
		void navigator.clipboard.writeText(text).then(() => toast(`${what} copiée`));
	}

	// -------------------------------------------------------- retention

	let editRet = $state(false);
	let ret = $state({ audit_days: 365, network_days: 90, delivery_days: 30 });
	let retErr = $state<Record<string, string>>({});
	let busy = $state(false);
	function openRet() {
		if (!data) return;
		const r = data.retention;
		ret = { audit_days: r.audit_days, network_days: r.network_days, delivery_days: r.delivery_days };
		retErr = {};
		editRet = true;
	}
	async function saveRet(ev: SubmitEvent) {
		ev.preventDefault();
		busy = true;
		try {
			const r = await api<Retention>('PUT', '/compliance/retention', {
				audit_days: Number(ret.audit_days), network_days: Number(ret.network_days), delivery_days: Number(ret.delivery_days)
			});
			if (data) data.retention = r;
			editRet = false;
			toast('Durées de conservation enregistrées');
		} catch (e) {
			if (e instanceof ApiError && e.code === 'validation_failed') retErr = (e.details?.fields ?? {}) as Record<string, string>;
			else error = errorMessage(e);
		} finally {
			busy = false;
		}
	}
	const groups = [
		{ key: 'audit_days', label: 'Audit et connexions', min: 90, text: 'Journal d’audit (actions des administrateurs, connexions à la console et au SSO), demandes des personnes closes.' },
		{ key: 'network_days', label: 'RADIUS et TACACS+', min: 7, text: 'Authentifications Wi-Fi, VPN et des équipements réseau, commandes TACACS+.' },
		{ key: 'delivery_days', label: 'Envois et alertes', min: 7,
			text: 'Envois des webhooks, file d’export Graylog, alertes résolues, historique des mises à jour et des sauvegardes.' }
	] as const;
	const purgeLabels: Record<string, string> = {
		audit: 'événements d’audit', radius: 'RADIUS', tacacs: 'TACACS+', webhook_deliveries: 'envois de webhooks', gelf_queue: 'file Graylog',
		health_alerts: 'alertes', update_runs: 'mises à jour', backup_runs: 'sauvegardes', privacy_requests: 'demandes'
	};
	function purgeLine(p: Record<string, unknown> | undefined): string {
		if (!p) return '';
		const parts = Object.entries(p)
			.filter(([k, v]) => k !== 'anchor' && typeof v === 'number' && v > 0)
			.map(([k, v]) => `${v} ${purgeLabels[k] ?? k}`);
		return parts.length ? parts.join(', ') : 'rien à supprimer';
	}
	function years(days: number): string {
		if (days % 365 === 0) return `${days / 365} an${days / 365 > 1 ? 's' : ''}`;
		if (days % 30 === 0 && days < 365) return `${days / 30} mois`;
		return `${days} jours`;
	}

	// --------------------------------------------------------- requests

	let requests = $state<PrivacyRequest[] | null>(null);
	let filter = $state<'' | 'open' | 'done' | 'rejected'>('open');
	async function loadRequests() {
		if (!canManage) return;
		try {
			const q = filter ? `?status=${filter}` : '';
			requests = (await api<{ requests: PrivacyRequest[] }>('GET', '/privacy/requests' + q)).requests;
		} catch (e) {
			error = errorMessage(e);
		}
	}
	$effect(() => {
		void filter;
		if (tab === 'requests') void loadRequests();
	});
	function refresh() {
		void load();
		void loadRequests();
	}
	const kindText = { export: 'Accès (export)', erase: 'Effacement' } as const;
	function statusChip(r: PrivacyRequest): [string, string] {
		if (r.status === 'done') return ['Traitée', 'ok'];
		if (r.status === 'rejected') return ['Refusée', ''];
		if (r.overdue) return ['En retard', 'bad'];
		if (new Date(r.due_at).getTime() - Date.now() < 7 * 86400000) return ['À traiter vite', 'warn'];
		return ['Ouverte', 'accent'];
	}

	// New request.
	let creating = $state(false);
	let form = $state({ kind: 'export' as 'export' | 'erase', subject_id: '', subject: '', identifiers: '', received: '', notes: '' });
	let formErr = $state<Record<string, string>>({});
	let present = $state<DirUser[] | null>(null);
	let deleted = $state<DeletedObject[] | null>(null);
	let search = $state('');
	function today(): string {
		const d = new Date();
		return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
	}
	async function openCreate() {
		form = { kind: 'export', subject_id: '', subject: '', identifiers: '', received: today(), notes: '' };
		formErr = {};
		search = '';
		creating = true;
		if (can('users.read') && present === null) {
			api<{ users: DirUser[] }>('GET', '/users').then((r) => (present = r.users)).catch(() => (present = []));
			api<RecycleBin>('GET', '/recycle-bin').then((r) => (deleted = (r.objects ?? []).filter((o) => o.kind === 'user'))).catch(() => (deleted = []));
		}
	}
	interface Choice { id: string; label: string; detail: string }
	const choices = $derived.by((): Choice[] => {
		const q = search.trim().toLowerCase();
		const list: Choice[] =
			form.kind === 'export'
				? (present ?? []).map((u) => ({ id: u.id, label: u.display_name || u.login, detail: u.login + (u.mail ? ' · ' + u.mail : '') }))
				: (deleted ?? []).map((o) => ({ id: o.id, label: o.display_name || o.name, detail: (o.login ?? '') + ` · supprimé le ${formatDate(o.deleted_at)}` }));
		return list.filter((c) => !q || (c.label + ' ' + c.detail).toLowerCase().includes(q)).slice(0, 50);
	});
	const fieldText: Record<string, string> = {
		required: 'obligatoire', invalid: 'valeur invalide', too_many: '30 identifiants au plus', still_present: 'ce compte existe encore dans l’annuaire',
		not_found: 'compte introuvable', range: 'date hors limites (pas plus d’un an)', too_long: 'trop long', read_only: 'ne peut pas changer'
	};
	function idsOf(text: string): string[] {
		return text.split(/[\n,;]/).map((s) => s.trim()).filter(Boolean);
	}
	async function create(ev: SubmitEvent) {
		ev.preventDefault();
		busy = true;
		formErr = {};
		try {
			const body: Record<string, unknown> = { kind: form.kind, identifiers: idsOf(form.identifiers), notes: form.notes };
			if (form.subject_id) body.subject_id = form.subject_id;
			if (form.subject.trim()) body.subject = form.subject.trim();
			if (form.received && form.received !== today()) body.received_at = new Date(form.received + 'T12:00:00').toISOString();
			const r = await api<PrivacyRequest>('POST', '/privacy/requests', body);
			creating = false;
			toast('Demande enregistrée');
			filter = 'open';
			refresh();
			detail = r;
		} catch (e) {
			if (e instanceof ApiError && e.code === 'validation_failed') formErr = (e.details?.fields ?? {}) as Record<string, string>;
			else formErr = { _: errorMessage(e) };
		} finally {
			busy = false;
		}
	}
	function idErrors(): string {
		const bad = Object.entries(formErr).filter(([k]) => k.startsWith('identifiers.'));
		return bad.length ? `identifiant n° ${bad.map(([k]) => Number(k.split('.')[1]) + 1).join(', ')} invalide (3 à 256 caractères)` : '';
	}

	// One request.
	let detail = $state<PrivacyRequest | null>(null);
	let dError = $state('');
	let action = $state<'' | 'extend' | 'reject' | 'erase' | 'notes'>('');
	let reason = $state('');
	let code = $state('');
	let notes = $state('');
	let idText = $state('');
	function openDetail(r: PrivacyRequest) {
		detail = r;
		dError = '';
		action = '';
	}
	function start(a: typeof action) {
		action = a;
		reason = '';
		code = '';
		dError = '';
		if (a === 'notes' && detail) {
			notes = detail.notes ?? '';
			idText = detail.identifiers.join('\n');
		}
	}
	async function run(fn: () => Promise<PrivacyRequest>, done: string) {
		busy = true;
		dError = '';
		try {
			detail = await fn();
			action = '';
			toast(done);
			refresh();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'identifier_in_use') {
				const d = e.details ?? {};
				dError = `L’identifiant « ${String(d.identifier ?? '')} » appartient au compte ${String(d.login ?? '')} : retirez-le de la demande.`;
			} else if (e instanceof ApiError && e.code === 'validation_failed') {
				const f = (e.details?.fields ?? {}) as Record<string, string>;
				dError = Object.entries(f).map(([k, v]) => `${k} : ${fieldText[v] ?? v}`).join(' · ');
			} else dError = errorMessage(e);
		} finally {
			busy = false;
		}
	}
	const post = (path: string, body?: unknown) => api<PrivacyRequest>('POST', `/privacy/requests/${detail!.id}${path}`, body);
	async function exportData() {
		if (!detail) return;
		busy = true;
		dError = '';
		try {
			const data = await api<Record<string, unknown>>('POST', `/privacy/requests/${detail.id}/export`);
			const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
			const a = document.createElement('a');
			a.href = URL.createObjectURL(blob);
			a.download = `libreds-export-${detail.id.slice(0, 8)}-${today().replaceAll('-', '')}.json`;
			a.click();
			setTimeout(() => URL.revokeObjectURL(a.href), 1000);
			detail = await api<PrivacyRequest>('GET', `/privacy/requests/${detail.id}`);
			toast('Export téléchargé');
		} catch (e) {
			dError = errorMessage(e);
		} finally {
			busy = false;
		}
	}
	const resultLabels: Record<string, string> = {
		app_passwords: 'mots de passe d’application', sessions: 'sessions', mfa: 'facteurs MFA', ssh_keys: 'clés SSH', ssh_certificates: 'certificats SSH',
		smart_cards: 'cartes à puce', enrollments: 'codes d’enrôlement', device_requests: 'demandes SSH', login_failures: 'échecs de connexion',
		throttle: 'limitations', audit: 'événements d’audit', radius: 'RADIUS', tacacs: 'TACACS+', alerts: 'alertes', administrators: 'noms d’administrateurs',
		elevations: 'élévations', devices: 'ordinateurs'
	};
	function counts(m: Record<string, number> | undefined): string {
		const e = Object.entries(m ?? {}).filter(([, v]) => v > 0);
		return e.length ? e.map(([k, v]) => `${v} ${resultLabels[k] ?? k}`).join(', ') : 'aucun';
	}
</script>

<svelte:head><title>Conformité — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Conformité (RGPD, NIS2)</h1>
		<p>Journal d’audit infalsifiable, durées de conservation des journaux et demandes des personnes (accès, effacement).</p>
	</div>
	{#if tab === 'requests' && canManage}<button type="button" class="btnp" onclick={openCreate}>+ Demande</button>{/if}
</div>

{#if error}<div class="alert error">{error}</div>{/if}

<div class="pills" role="tablist" style="margin: 0 0 14px">
	<button type="button" role="tab" class="pill" class:on={tab === 'chain'} aria-selected={tab === 'chain'} onclick={() => show('chain')}>Intégrité du journal</button>
	<button type="button" role="tab" class="pill" class:on={tab === 'retention'} aria-selected={tab === 'retention'} onclick={() => show('retention')}>Conservation</button>
	<button type="button" role="tab" class="pill" class:on={tab === 'requests'} aria-selected={tab === 'requests'} onclick={() => show('requests')}>
		Demandes des personnes{#if data?.requests.open}&nbsp;· {data.requests.open}{/if}
	</button>
</div>

{#if data}
	{@const c = data.chain}
	{#if tab === 'chain'}
		<section class="card pad">
			<div class="row" style="justify-content: space-between; align-items: flex-start">
				<div>
					<h2 class="h">Chaîne d’empreintes</h2>
					<p class="small muted" style="margin: 0">
						Chaque événement d’audit est scellé dans une chaîne : son empreinte couvre la précédente. Une modification ou une suppression hors
						de LibreDS, même directement dans la base, est détectée. Un point d’ancrage signé est envoyé chaque jour à Graylog et aux webhooks
						(événement « audit.anchor ») : gardé hors du serveur, il prouve l’état de la chaîne à cette date.
					</p>
				</div>
				<button type="button" class="btn" disabled={c.verifying} onclick={verify}>{c.verifying ? 'Vérification…' : 'Vérifier maintenant'}</button>
			</div>
			<div class="stats">
				<div><b>{c.head_seq.toLocaleString('fr-FR')}</b><span>maillons depuis le début</span></div>
				<div><b>{Math.max(0, c.head_seq - c.first_seq + 1).toLocaleString('fr-FR')}</b><span>conservés (depuis n° {c.first_seq})</span></div>
				<div><b>{c.pending.toLocaleString('fr-FR')}</b><span>en attente de scellement</span></div>
			</div>
			{#if c.verification}
				{@const v = c.verification}
				<div class="alert {v.ok ? 'ok' : 'error'}" style="margin-top: 12px">
					{#if v.ok}
						Journal intègre : {v.checked.toLocaleString('fr-FR')} maillon(s) vérifié(s) {relative(v.finished_at)}{v.anchors ? `, ${v.anchors} point(s) d’ancrage` : ''}{v.pseudonymized
							? `, dont ${v.pseudonymized} pseudonymisé(s) par un effacement`
							: ''}.
					{:else}
						<b>{v.problem_count} anomalie(s)</b> trouvée(s) le {formatDate(v.finished_at)} :
						<ul style="margin: 6px 0 0">
							{#each v.problems ?? [] as p, i (i)}<li>{problemLine(p)}</li>{/each}
						</ul>
						{#if v.problem_count > (v.problems?.length ?? 0)}<div class="small">Seules les {v.problems?.length} premières sont listées.</div>{/if}
					{/if}
				</div>
			{:else}
				<p class="small muted">Pas encore vérifié : la vérification a lieu chaque jour.</p>
			{/if}
		</section>

		<section class="card pad" style="margin-top: 14px">
			<h2 class="h">Points d’ancrage</h2>
			<dl class="kv">
				<dt>Clé publique</dt>
				<dd><code>{c.fingerprint}</code> <button type="button" class="lnk" onclick={() => copy(c.public_key, 'Clé publique')}>Copier (PEM)</button></dd>
				{#if c.last_anchor}<dt>Dernier ancrage</dt><dd>n° {c.last_anchor.seq}, {formatDate(c.last_anchor.signed_at)}</dd>{/if}
				{#if c.start_anchor}
					<dt>Début de la chaîne</dt>
					<dd>ancrage de purge n° {c.start_anchor.seq} du {formatDate(c.start_anchor.signed_at)} ({c.start_anchor.purged ?? 0} événement(s) purgé(s))</dd>
				{/if}
			</dl>
			{#if anchors === null}
				<button type="button" class="btn sm" style="margin-top: 10px" onclick={loadAnchors}>Afficher les points d’ancrage</button>
			{:else}
				<div style="overflow-x: auto; margin-top: 10px">
					<table class="t">
						<thead><tr><th>Type</th><th>Maillon</th><th>Signé le</th><th>Empreinte</th></tr></thead>
						<tbody>
							{#each anchors as a (a.id)}
								<tr>
									<td>{a.kind === 'purge' ? 'Purge' : 'Quotidien'}</td>
									<td>{a.seq}</td>
									<td class="small">{formatDate(a.signed_at)}</td>
									<td><code class="small">{a.hash.slice(0, 16)}…</code> <button type="button" class="lnk small" onclick={() => copy(a.hash, 'Empreinte')}>Copier</button></td>
								</tr>
							{:else}
								<tr><td colspan="4" class="muted">Aucun point d’ancrage : le premier est signé dans la journée.</td></tr>
							{/each}
						</tbody>
					</table>
				</div>
				<p class="small muted">Vérification hors de LibreDS : voir la documentation « Conformité » (openssl).</p>
			{/if}
		</section>
	{:else if tab === 'retention'}
		{@const r = data.retention}
		<section class="card pad">
			<div class="row" style="justify-content: space-between; align-items: flex-start">
				<div>
					<h2 class="h">Durées de conservation</h2>
					<p class="small muted" style="margin: 0">Les données plus anciennes sont supprimées chaque jour par la console principale.</p>
				</div>
				{#if canSettings}<button type="button" class="btn" onclick={openRet}>Modifier</button>{/if}
			</div>
			<table class="t" style="margin-top: 10px">
				<tbody>
					{#each groups as g (g.key)}
						<tr><td><b>{g.label}</b><div class="small muted">{g.text}</div></td><td style="white-space: nowrap">{years(r[g.key])}</td></tr>
					{/each}
				</tbody>
			</table>
			<p class="small muted" style="margin: 10px 0 0">
				{#if r.updated_by}Modifiées le {formatDate(r.updated_at)} par {r.updated_by}. {/if}
				{#if r.last_purge_at}Dernière purge {relative(r.last_purge_at)} : {purgeLine(r.last_purge)}.{:else}Pas encore de purge.{/if}
			</p>
			<p class="small muted" style="margin: 6px 0 0">
				Avant de supprimer des événements d’audit, LibreDS signe un point d’ancrage de purge : la vérification repart de lui. Les sauvegardes
				et les données déjà envoyées à Graylog ou aux webhooks suivent leurs propres durées.
			</p>
		</section>
	{:else if !canManage}
		<div class="alert">La gestion des demandes des personnes demande la permission « privacy.manage » (administrateur global).</div>
	{:else}
		<div class="row" style="gap: 6px; margin-bottom: 10px">
			{#each [['open', 'Ouvertes'], ['done', 'Traitées'], ['rejected', 'Refusées'], ['', 'Toutes']] as [k, l] (k)}
				<button type="button" class="pill" class:on={filter === k} onclick={() => (filter = k as typeof filter)}>{l}</button>
			{/each}
			{#if data.requests.overdue}<span class="chip bad">{data.requests.overdue} en retard</span>{/if}
		</div>
		<section class="card">
			<div style="overflow-x: auto">
				<table class="t">
					<thead><tr><th>Personne</th><th>Type</th><th>Reçue</th><th>Échéance</th><th>État</th><th></th></tr></thead>
					<tbody>
						{#each requests ?? [] as r (r.id)}
							{@const st = statusChip(r)}
							<tr>
								<td>{r.subject}</td>
								<td>{kindText[r.kind]}</td>
								<td class="small">{formatDate(r.received_at)}</td>
								<td class="small">{formatDate(r.due_at)}{r.extended ? ' (prolongée)' : ''}</td>
								<td><span class="chip {st[1]}">{st[0]}</span></td>
								<td style="text-align: right"><button type="button" class="lnk" onclick={() => openDetail(r)}>Ouvrir</button></td>
							</tr>
						{:else}
							<tr><td colspan="6" class="muted">{requests === null ? 'Chargement…' : 'Aucune demande.'}</td></tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>
		<p class="small muted">
			Réponse due sous un mois, prolongeable une fois jusqu’à trois mois (RGPD, art. 12). L’effacement exige que le compte ait d’abord été supprimé de
			l’annuaire.
		</p>
	{/if}
{/if}

{#if editRet}
	<Modal title="Durées de conservation" onclose={() => (editRet = false)}>
		<form class="stack" onsubmit={saveRet}>
			{#each groups as g (g.key)}
				<label class="field">
					<span>{g.label} (jours, {g.min} à 3650)</span>
					<input class="inp" type="number" min={g.min} max="3650" bind:value={ret[g.key]} />
					{#if retErr[g.key]}<span class="err small">entre {g.min} et 3650 jours</span>{/if}
				</label>
			{/each}
			<p class="small muted" style="margin: 0">Une durée raccourcie supprime les données plus anciennes à la prochaine purge (dans les 24 h).</p>
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (editRet = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={busy}>Enregistrer</button>
			</div>
		</form>
	</Modal>
{/if}

{#if creating}
	<Modal title="Nouvelle demande" wide onclose={() => (creating = false)}>
		<form class="stack" onsubmit={create}>
			<div class="row" style="gap: 6px">
				<button type="button" class="pill" class:on={form.kind === 'export'} onclick={() => ((form.kind = 'export'), (form.subject_id = ''))}>Accès (export des données)</button>
				<button type="button" class="pill" class:on={form.kind === 'erase'} onclick={() => ((form.kind = 'erase'), (form.subject_id = ''))}>Effacement</button>
			</div>
			<div class="field fieldbox">
				<span>Compte de l’annuaire {form.kind === 'erase' ? '(supprimé, dans la corbeille)' : ''} — facultatif</span>
				<input class="inp" type="search" placeholder="Rechercher" bind:value={search} />
				<div class="pick">
					<label class="opt"><input type="radio" name="subject" value="" bind:group={form.subject_id} /> Aucun : identifiants seulement</label>
					{#each choices as ch (ch.id)}
						<label class="opt"><input type="radio" name="subject" value={ch.id} bind:group={form.subject_id} /> {ch.label} <span class="muted small">{ch.detail}</span></label>
					{/each}
				</div>
				{#if formErr.subject_id}<span class="err small">{fieldText[formErr.subject_id] ?? formErr.subject_id}</span>{/if}
			</div>
			<label class="field">
				<span>Autres identifiants (un par ligne : identifiant, adresse e-mail, nom complet)</span>
				<textarea class="inp" rows="3" bind:value={form.identifiers}></textarea>
				<span class="small muted">Les noms et adresses du compte choisi sont ajoutés. Ils servent à retrouver la personne dans les journaux.</span>
				{#if formErr.identifiers}<span class="err small">{fieldText[formErr.identifiers] ?? formErr.identifiers}</span>{/if}
				{#if idErrors()}<span class="err small">{idErrors()}</span>{/if}
			</label>
			<div class="row" style="gap: 12px; align-items: flex-start">
				<label class="field" style="flex: 1">
					<span>Nom affiché (facultatif)</span>
					<input class="inp" bind:value={form.subject} />
				</label>
				<label class="field">
					<span>Reçue le</span>
					<input class="inp" type="date" bind:value={form.received} />
					{#if formErr.received_at}<span class="err small">{fieldText[formErr.received_at]}</span>{/if}
				</label>
			</div>
			<label class="field">
				<span>Notes (moyen de réception, vérification d’identité…)</span>
				<textarea class="inp" rows="2" bind:value={form.notes}></textarea>
			</label>
			{#if formErr._}<div class="alert error">{formErr._}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (creating = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={busy}>Enregistrer</button>
			</div>
		</form>
	</Modal>
{/if}

{#if detail}
	{@const r = detail}
	{@const st = statusChip(r)}
	<Modal title={`${kindText[r.kind]} — ${r.subject}`} wide onclose={() => (detail = null)}>
		<div class="stack">
			<dl class="kv">
				<dt>État</dt><dd><span class="chip {st[1]}">{st[0]}</span></dd>
				<dt>Reçue</dt><dd>{formatDate(r.received_at)}{r.created_by ? ` (enregistrée par ${r.created_by})` : ''}</dd>
				<dt>Échéance</dt><dd>{formatDate(r.due_at)}{r.extended ? ` — prolongée : ${r.extension_reason ?? ''}` : ''}</dd>
				{#if r.identifiers.length}<dt>Identifiants</dt><dd>{r.identifiers.join(', ')}</dd>{/if}
				{#if r.notes}<dt>Notes</dt><dd style="white-space: pre-wrap">{r.notes}</dd>{/if}
				{#if r.exported_at}<dt>Exportée</dt><dd>{formatDate(r.exported_at)}</dd>{/if}
				{#if r.closed_at}<dt>Close</dt><dd>{formatDate(r.closed_at)}{r.closed_by ? ` par ${r.closed_by}` : ''}{r.reason ? ` — ${r.reason}` : ''}</dd>{/if}
				{#if r.result}
					<dt>Pseudonyme</dt><dd><code>{r.result.pseudonym}</code></dd>
					<dt>Supprimé</dt><dd>{counts(r.result.deleted)}{r.result.recycle_bin ? ', copie de la corbeille' : ''}</dd>
					<dt>Pseudonymisé</dt><dd>{counts(r.result.replaced)}</dd>
				{/if}
			</dl>

			{#if r.status === 'open'}
				{#if action === ''}
					<div class="row" style="gap: 8px; flex-wrap: wrap">
						{#if r.kind === 'export'}
							<button type="button" class="btnp" disabled={busy} onclick={exportData}>Exporter les données (JSON)</button>
							<button type="button" class="btn" disabled={busy || !r.exported_at} onclick={() => run(() => post('/complete'), 'Demande close')}>Marquer comme traitée</button>
						{:else}
							<button type="button" class="btn danger" onclick={() => start('erase')}>Effacer…</button>
						{/if}
						<button type="button" class="btn" onclick={() => start('notes')}>Modifier</button>
						{#if !r.extended}<button type="button" class="btn" onclick={() => start('extend')}>Prolonger le délai</button>{/if}
						<button type="button" class="btn" onclick={() => start('reject')}>Refuser</button>
					</div>
				{:else if action === 'extend' || action === 'reject'}
					<form class="stack" onsubmit={(e) => { e.preventDefault(); void run(() => post('/' + action, { reason }), action === 'extend' ? 'Délai prolongé' : 'Demande refusée'); }}>
						<label class="field">
							<span>{action === 'extend' ? 'Motif de la prolongation (communiqué à la personne)' : 'Motif du refus'}</span>
							<textarea class="inp" rows="2" bind:value={reason}></textarea>
						</label>
						<div class="row" style="justify-content: flex-end">
							<button type="button" class="btn" onclick={() => (action = '')}>Annuler</button>
							<button type="submit" class="btnp" disabled={busy || !reason.trim()}>{action === 'extend' ? 'Prolonger à 3 mois' : 'Refuser'}</button>
						</div>
					</form>
				{:else if action === 'notes'}
					<form class="stack" onsubmit={(e) => { e.preventDefault(); void run(() => api<PrivacyRequest>('PATCH', `/privacy/requests/${r.id}`, { notes, identifiers: idsOf(idText) }), 'Demande modifiée'); }}>
						<label class="field"><span>Identifiants (un par ligne)</span><textarea class="inp" rows="3" bind:value={idText}></textarea></label>
						<label class="field"><span>Notes</span><textarea class="inp" rows="3" bind:value={notes}></textarea></label>
						<div class="row" style="justify-content: flex-end">
							<button type="button" class="btn" onclick={() => (action = '')}>Annuler</button>
							<button type="submit" class="btnp" disabled={busy}>Enregistrer</button>
						</div>
					</form>
				{:else if action === 'erase'}
					<form class="stack" onsubmit={(e) => { e.preventDefault(); void run(() => post('/erase', { current_code: code }), 'Données effacées'); }}>
						<div class="alert warn small">
							Irréversible. Sont supprimés : mots de passe d’application, sessions, facteurs MFA, clés SSH, cartes à puce (certificats révoqués) et la
							copie de la corbeille. Dans les journaux (audit, RADIUS, TACACS+, alertes), les identifiants sont remplacés par un pseudonyme stable ; la
							chaîne d’audit reste vérifiable. Les sauvegardes et les données déjà envoyées à Graylog ou aux webhooks ne sont pas modifiées.
						</div>
						<p class="small" style="margin: 0">Confirmez avec un code de votre application d’authentification (ou un code de secours) :</p>
						<CodeInput bind:value={code} recovery autosubmit={false} disabled={busy} label="Code de vérification" />
						<div class="row" style="justify-content: flex-end">
							<button type="button" class="btn" onclick={() => (action = '')}>Annuler</button>
							<button type="submit" class="btn danger" disabled={busy || !code.trim()}>Effacer définitivement</button>
						</div>
					</form>
				{/if}
			{/if}
			{#if dError}<div class="alert error">{dError}</div>{/if}
		</div>
	</Modal>
{/if}

<style>
	.pills { display: flex; flex-wrap: wrap; gap: 6px; }
	.pill { font: inherit; font-size: 13px; border: 1px solid var(--border); background: var(--surface); border-radius: 999px; padding: 5px 12px; cursor: pointer; color: var(--text); }
	.pill.on { background: var(--accent-bg); border-color: #c7d2fe; color: var(--link); font-weight: 600; }
	.pad { padding: 14px 16px; }
	.h { margin: 0 0 6px; font-size: 15px; }
	.stats { display: flex; gap: 28px; margin-top: 14px; flex-wrap: wrap; }
	.stats div { display: flex; flex-direction: column; }
	.stats b { font-size: 20px; }
	.stats span { font-size: 12px; color: var(--muted); }
	.kv { display: grid; grid-template-columns: max-content 1fr; gap: 6px 16px; margin: 0; font-size: 13px; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; word-break: break-word; }
	.pick { max-height: 200px; overflow: auto; border: 1px solid var(--border); border-radius: 8px; padding: 6px 8px; }
	.opt { display: flex; gap: 8px; align-items: baseline; padding: 3px 0; font-size: 13px; }
	.err { color: var(--danger); }
	.fieldbox { font-size: 13px; font-weight: 500; display: flex; flex-direction: column; gap: 4px; }
</style>
