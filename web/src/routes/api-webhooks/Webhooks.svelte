<script lang="ts">
	// Webhooks: endpoints that receive the audit events, signed with their
	// own secret. Managed by the global administrator only.
	import { onMount } from 'svelte';
	import { api, ApiError, type Webhook, type WebhookAttempt, type WebhookDelivery, type WebhookInput, type WebhookSecret } from '#lib/api.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import {
		actionLabels,
		errorMessage,
		formatDate,
		relative,
		webhookErrors,
		webhookFamilies,
		webhookFieldErrors,
		webhookStates
	} from '#lib/i18n.ts';
	import Modal from '#lib/components/Modal.svelte';

	const allowed = $derived(can('webhooks.write'));

	let hooks = $state<Webhook[] | null>(null);
	let error = $state('');
	let selected = $state('');
	const sel = $derived(hooks?.find((h) => h.id === selected) ?? null);

	async function load() {
		error = '';
		try {
			hooks = (await api<{ webhooks: Webhook[] }>('GET', '/webhooks')).webhooks;
			if (!selected && hooks.length) selected = hooks[0].id;
		} catch (err) {
			error = errorMessage(err);
		}
	}
	onMount(() => {
		if (allowed) load();
	});

	// --------------------------------------------------------------- summaries
	const familyOf = (events: string[]) => webhookFamilies.filter((f) => f.events.every((e) => events.includes(e)));
	function eventsSummary(events: string[]): string {
		if (events.includes('*')) return 'Tous les événements';
		const fams = familyOf(events);
		const covered = new Set(fams.flatMap((f) => f.events));
		const rest = events.filter((e) => !covered.has(e));
		return [...fams.map((f) => f.label), ...rest].join(', ');
	}
	const failText = (h: { last_error: string; last_status?: number }) =>
		(webhookErrors[h.last_error] ?? h.last_error) + (h.last_status ? ` (HTTP ${h.last_status})` : '');
	function until(iso?: string): string {
		if (!iso) return '';
		const s = Math.round((new Date(iso).getTime() - Date.now()) / 1000);
		if (s < 60) return 'dans moins d’une minute';
		if (s < 3600) return `dans ${Math.ceil(s / 60)} min`;
		return `dans ${Math.round(s / 3600)} h`;
	}

	// ------------------------------------------------------------------- form
	let formOpen = $state(false);
	let editing = $state<Webhook | null>(null);
	let fName = $state('');
	let fURL = $state('');
	let fAll = $state(false);
	let fFamilies = $state<string[]>([]);
	let fOther = $state('');
	let fFailures = $state(false);
	let fEnabled = $state(true);
	let fCA = $state('');
	let fieldErr = $state<Record<string, string>>({});
	let formError = $state('');
	let saving = $state(false);

	function openForm(h: Webhook | null) {
		editing = h;
		fName = h?.name ?? '';
		fURL = h?.url ?? '';
		const events = h?.events ?? ['users.*', 'user.*', 'templates.*'];
		fAll = events.includes('*');
		const fams = fAll ? [] : familyOf(events);
		fFamilies = fams.map((f) => f.key);
		const covered = new Set(fams.flatMap((f) => f.events));
		fOther = fAll ? '' : events.filter((e) => !covered.has(e)).join('\n');
		fFailures = h?.include_failures ?? false;
		fEnabled = h?.enabled ?? true;
		fCA = h?.ca_certificate ?? '';
		fieldErr = {};
		formError = '';
		formOpen = true;
	}

	const otherList = $derived(
		fOther
			.split(/[\s,]+/)
			.map((x) => x.trim())
			.filter(Boolean)
	);
	const formEvents = $derived(
		fAll ? ['*'] : [...webhookFamilies.filter((f) => fFamilies.includes(f.key)).flatMap((f) => f.events), ...otherList]
	);
	const eventErrors = $derived(Object.entries(fieldErr).filter(([k]) => k.startsWith('events.')));

	async function save(e: SubmitEvent) {
		e.preventDefault();
		fieldErr = {};
		formError = '';
		if (!formEvents.length) {
			fieldErr = { events: 'required' };
			return;
		}
		const body: WebhookInput = { name: fName, url: fURL, events: formEvents, include_failures: fFailures, ca_certificate: fCA };
		saving = true;
		try {
			if (editing) {
				const h = await api<Webhook>('PATCH', `/webhooks/${editing.id}`, { ...body, enabled: fEnabled });
				toast(`Webhook « ${h.name || h.url} » enregistré`);
				selected = h.id;
			} else {
				const c = await api<WebhookSecret>('POST', '/webhooks', body);
				selected = c.webhook.id;
				shown = { name: c.webhook.name || c.webhook.url, secret: c.secret, rotated: false };
			}
			formOpen = false;
			await load();
		} catch (err) {
			if (err instanceof ApiError && err.code === 'validation_failed') fieldErr = (err.details?.fields ?? {}) as Record<string, string>;
			else formError = errorMessage(err);
		} finally {
			saving = false;
		}
	}
	// The index of an invalid event in formEvents, back to its text.
	const badEvent = (k: string) => formEvents[Number(k.split('.')[1])] ?? '';

	// ---------------------------------------------------------------- secrets
	let shown = $state<{ name: string; secret: string; rotated: boolean } | null>(null);
	let copied = $state(false);
	async function copySecret() {
		if (!shown) return;
		try {
			await navigator.clipboard.writeText(shown.secret);
			copied = true;
			setTimeout(() => (copied = false), 2000);
		} catch {
			// Clipboard refused: the secret stays selectable.
		}
	}

	let confirm = $state<{ kind: 'delete' | 'secret'; hook: Webhook } | null>(null);
	let busy = $state(false);
	async function confirmed() {
		if (!confirm) return;
		const { kind, hook } = confirm;
		busy = true;
		try {
			if (kind === 'delete') {
				await api('DELETE', `/webhooks/${hook.id}`);
				toast(`Webhook « ${hook.name || hook.url} » supprimé`);
				if (selected === hook.id) selected = '';
			} else {
				const c = await api<WebhookSecret>('POST', `/webhooks/${hook.id}/secret`);
				shown = { name: hook.name || hook.url, secret: c.secret, rotated: true };
			}
			confirm = null;
			await load();
		} catch (err) {
			toast(errorMessage(err));
		} finally {
			busy = false;
		}
	}

	async function setEnabled(h: Webhook, enabled: boolean) {
		try {
			await api('PATCH', `/webhooks/${h.id}`, { enabled });
			toast(enabled ? 'Webhook réactivé' : 'Webhook suspendu : aucun événement n’est mis en file');
			await load();
		} catch (err) {
			toast(errorMessage(err));
		}
	}

	// ------------------------------------------------------------------- test
	let testing = $state('');
	let tested = $state<Record<string, WebhookAttempt>>({});
	async function test(h: Webhook) {
		testing = h.id;
		try {
			const a = await api<WebhookAttempt>('POST', `/webhooks/${h.id}/test`);
			tested[h.id] = a;
			toast(a.ok ? `Événement ping livré (HTTP ${a.status}, ${a.duration_ms} ms)` : `Ping non livré : ${failText({ last_error: a.error ?? '', last_status: a.status })}`);
		} catch (err) {
			toast(errorMessage(err));
		} finally {
			testing = '';
		}
	}

	// ------------------------------------------------------------- deliveries
	let deliveries = $state<WebhookDelivery[]>([]);
	let more = $state(false);
	let dLoading = $state(false);
	async function loadDeliveries(id: string, before = 0) {
		dLoading = true;
		try {
			const r = await api<{ deliveries: WebhookDelivery[] }>('GET', `/webhooks/${id}/deliveries?limit=25${before ? '&before=' + before : ''}`);
			deliveries = before ? [...deliveries, ...r.deliveries] : r.deliveries;
			more = r.deliveries.length === 25;
		} catch (err) {
			toast(errorMessage(err));
		} finally {
			dLoading = false;
		}
	}
	$effect(() => {
		if (selected) loadDeliveries(selected);
		else deliveries = [];
	});
	async function retry(d: WebhookDelivery) {
		if (!sel) return;
		try {
			await api('POST', `/webhooks/${sel.id}/deliveries/${d.id}/retry`);
			toast('Envoi relancé : il part dans quelques secondes');
			await loadDeliveries(sel.id);
		} catch (err) {
			toast(errorMessage(err));
		}
	}
</script>

{#if !allowed}
	<div class="card pad">
		<p style="margin: 0">
			Les webhooks envoient le journal d’audit hors de LibreDS : seul l’<b>administrateur global</b> peut les voir et les gérer (permission
			<code>webhooks.write</code>, jamais donnée à un compte de service).
		</p>
	</div>
{:else}
	{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}
	<div class="intro row">
		<p class="muted small" style="margin: 0; flex: 1">
			Chaque événement du journal d’audit auquel un webhook est abonné lui est envoyé en JSON (POST), signé avec son secret (en-tête
			<code>X-LibreDS-Signature</code>, HMAC-SHA256). Un envoi refusé est retenté 8 fois en un jour environ.
		</p>
		<button type="button" class="btnp" onclick={() => openForm(null)}>+ Webhook</button>
	</div>

	{#if hooks && !hooks.length}
		<div class="card pad empty">
			<h2>Aucun webhook</h2>
			<p class="muted">
				Ajoutez l’adresse d’un outil d’automatisation, d’un SIEM ou de votre propre service : il recevra par exemple chaque création ou départ
				d’utilisateur, chaque changement de groupe ou chaque inscription d’ordinateur.
			</p>
		</div>
	{:else if hooks}
		<div class="split">
			<div class="card list">
				<table class="t">
					<thead><tr><th>Webhook</th><th class="hide-m">Événements</th><th>État</th><th class="hide-m">Dernier envoi</th></tr></thead>
					<tbody>
						{#each hooks as h (h.id)}
							<tr class="clickable" class:sel={h.id === selected} onclick={() => (selected = h.id)}>
								<td>
									<div class="name">{h.name || '—'}</div>
									<div class="mono small muted url">{h.url}</div>
								</td>
								<td class="hide-m small">{eventsSummary(h.events)}</td>
								<td>
									{#if !h.enabled}<span class="chip">Suspendu</span>
									{:else if h.failures > 0}<span class="chip bad">En échec</span>
									{:else}<span class="chip ok">Actif</span>{/if}
									{#if h.pending}<div class="small muted">{h.pending} en attente</div>{/if}
								</td>
								<td class="hide-m small">
									{relative(h.last_attempt_at)}
									{#if h.last_status}<span class="muted">· HTTP {h.last_status}</span>{/if}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>

			{#if sel}
				<aside class="card pad stack detail">
					<div>
						<h2 style="margin: 0">{sel.name || 'Webhook'}</h2>
						<div class="mono small url">{sel.url}</div>
					</div>
					<div class="row">
						{#if !sel.enabled}<span class="chip">Suspendu</span>{:else if sel.failures > 0}<span class="chip bad">En échec</span>{:else}<span class="chip ok">Actif</span>{/if}
						{#if sel.include_failures}<span class="chip accent">échecs inclus</span>{/if}
						{#if sel.ca_certificate}<span class="chip">autorité ajoutée</span>{/if}
					</div>
					{#if sel.enabled && sel.failures > 0}
						<div class="alert warn">
							{sel.failures} essai{sel.failures > 1 ? 's' : ''} en échec de suite : {failText(sel)}. Les envois sont retentés automatiquement.
						</div>
					{/if}
					<dl class="kv">
						<dt>Événements</dt>
						<dd>
							{#if sel.events.includes('*')}Tous les événements{:else}
								{#each sel.events as e (e)}<code class="ev">{e}</code>{/each}
							{/if}
						</dd>
						<dt>Secret</dt>
						<dd>
							<span class="mono">lds_whs_…{sel.secret_hint}</span>
							{#if sel.previous_secret_until}<div class="small muted">L’ancien signe aussi jusqu’au {formatDate(sel.previous_secret_until)}.</div>{/if}
						</dd>
						<dt>Dernier essai</dt>
						<dd>{relative(sel.last_attempt_at)}{#if sel.last_status}{' · '}HTTP {sel.last_status}{/if}</dd>
						<dt>Dernière réussite</dt>
						<dd>{relative(sel.last_success_at)}</dd>
						<dt>En attente</dt>
						<dd>{sel.pending}</dd>
						{#if tested[sel.id]}
							{@const a = tested[sel.id]}
							<dt>Test</dt>
							<dd>
								{#if a.ok}<span class="chip ok">ping livré</span> HTTP {a.status}, {a.duration_ms} ms
								{:else}<span class="chip bad">échec</span> {failText({ last_error: a.error ?? '', last_status: a.status })}{/if}
							</dd>
						{/if}
					</dl>
					<div class="row">
						<button type="button" class="btn sm" disabled={testing === sel.id} onclick={() => test(sel)}>{testing === sel.id ? 'Envoi…' : 'Tester'}</button>
						<button type="button" class="btn sm" onclick={() => openForm(sel)}>Modifier</button>
						<button type="button" class="btn sm" onclick={() => setEnabled(sel, !sel.enabled)}>{sel.enabled ? 'Suspendre' : 'Réactiver'}</button>
						<button type="button" class="btn sm" onclick={() => (confirm = { kind: 'secret', hook: sel })}>Nouveau secret…</button>
						<button type="button" class="btn sm danger" onclick={() => (confirm = { kind: 'delete', hook: sel })}>Supprimer…</button>
					</div>

					<h3>Derniers envois</h3>
					{#if !deliveries.length}
						<p class="muted small" style="margin: 0">{dLoading ? 'Chargement…' : 'Aucun envoi pour l’instant.'}</p>
					{:else}
						<div class="scroll"><table class="t small deliveries">
							<thead><tr><th>Événement</th><th>État</th><th class="hide-m">Quand</th><th></th></tr></thead>
							<tbody>
								{#each deliveries as d (d.id)}
									<tr>
										<td>
											<code>{d.event_type}</code>
											{#if actionLabels[d.event_type]}<div class="muted">{actionLabels[d.event_type]}</div>{/if}
										</td>
										<td>
											<span class="chip {webhookStates[d.state].chip}">{webhookStates[d.state].label}</span>
											{#if d.last_status || d.last_error}
												<div class="muted">
													{#if d.last_error}{failText(d)}{:else}HTTP {d.last_status}{/if}{#if d.attempts > 1}{' · '}{d.attempts} essais{/if}
												</div>
											{/if}
											{#if d.state === 'pending' && d.attempts > 0}<div class="muted">nouvel essai {until(d.next_attempt_at)}</div>{/if}
										</td>
										<td class="hide-m" title={formatDate(d.finished_at ?? d.created_at)}>{relative(d.finished_at ?? d.created_at)}</td>
										<td class="act">{#if d.state !== 'pending'}<button type="button" class="lnk small" onclick={() => retry(d)}>Renvoyer</button>{/if}</td>
									</tr>
								{/each}
							</tbody>
						</table></div>
						{#if more}
							<button type="button" class="lnk small" disabled={dLoading} onclick={() => loadDeliveries(sel.id, deliveries[deliveries.length - 1].id)}>Envois plus anciens</button>
						{/if}
					{/if}
				</aside>
			{/if}
		</div>
	{/if}
{/if}

{#if formOpen}
	<Modal title={editing ? `Modifier « ${editing.name || editing.url} »` : 'Nouveau webhook'} onclose={() => (formOpen = false)} wide>
		<form class="stack" onsubmit={save}>
			<div class="two">
				<label class="field">
					<span>Nom <span class="muted small">facultatif</span></span>
					<input class="inp" bind:value={fName} placeholder="Automatisation" maxlength="100" />
					{#if fieldErr.name}<span class="err">{webhookFieldErrors[fieldErr.name] ?? fieldErr.name}</span>{/if}
				</label>
				<label class="field">
					<span>Adresse (URL)</span>
					<input class="inp mono" bind:value={fURL} placeholder="https://automatisation.entreprise.fr/webhook/libreds" required />
					{#if fieldErr.url}<span class="err">{webhookFieldErrors[fieldErr.url] ?? fieldErr.url}</span>{/if}
				</label>
			</div>

			<fieldset class="box">
				<legend>Événements</legend>
				<label class="row check"><input type="checkbox" bind:checked={fAll} /> <span><b>Tous les événements</b> <span class="muted small">y compris chaque connexion au SSO</span></span></label>
				{#if !fAll}
					<div class="families">
						{#each webhookFamilies as f (f.key)}
							<label class="row check">
								<input type="checkbox" value={f.key} bind:group={fFamilies} />
								<span>{f.label} <span class="muted small">{f.help}</span></span>
							</label>
						{/each}
					</div>
					<label class="field">
						<span>Autres actions <span class="muted small">une par ligne : action exacte (<code>users.offboard</code>) ou famille (<code>dns.*</code>), voir le journal d’audit</span></span>
						<textarea class="inp mono" rows="2" bind:value={fOther}></textarea>
					</label>
				{/if}
				{#if fieldErr.events}<span class="err">{fieldErr.events === 'required' ? 'Choisissez au moins un événement.' : webhookFieldErrors[fieldErr.events]}</span>{/if}
				{#each eventErrors as [k] (k)}<span class="err">Action invalide : « {badEvent(k)} » (minuscules, points, * à la fin).</span>{/each}
				<label class="row check"><input type="checkbox" bind:checked={fFailures} /> <span>Envoyer aussi les échecs <span class="muted small">(mot de passe refusé, action refusée…)</span></span></label>
			</fieldset>

			<details open={!!fCA}>
				<summary class="small">Autorité de certification du service (facultatif)</summary>
				<label class="field" style="margin-top: 8px">
					<span class="muted small">
						Certificat PEM de l’autorité qui a signé le certificat du service, s’il n’est reconnu ni par le système ni par l’autorité interne de
						LibreDS. La vérification du certificat n’est jamais désactivée.
					</span>
					<textarea class="inp mono" rows="4" bind:value={fCA} placeholder="-----BEGIN CERTIFICATE-----"></textarea>
					{#if fieldErr.ca_certificate}<span class="err">{fieldErr.ca_certificate === 'invalid' ? 'Certificat PEM invalide.' : webhookFieldErrors[fieldErr.ca_certificate]}</span>{/if}
				</label>
			</details>

			{#if editing}
				<label class="row check"><input type="checkbox" bind:checked={fEnabled} /> <span>Actif <span class="muted small">suspendu : aucun événement n’est mis en file</span></span></label>
			{/if}
			{#if !editing}
				<p class="muted small" style="margin: 0">Le secret de signature est créé avec le webhook et affiché une seule fois.</p>
			{/if}
			{#if formError}<div class="alert error">{formError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (formOpen = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={saving}>{saving ? 'Enregistrement…' : editing ? 'Enregistrer' : 'Créer le webhook'}</button>
			</div>
		</form>
	</Modal>
{/if}

{#if shown}
	<Modal title={`Secret de « ${shown.name} »`} onclose={() => (shown = null)}>
		<div class="stack">
			<div class="alert warn small">Copiez-le maintenant et enregistrez-le dans le service qui reçoit les événements : il ne sera plus affiché.</div>
			<div class="code-row">
				<code class="mono secret">{shown.secret}</code>
				<button type="button" class="btn sm" onclick={copySecret}>{copied ? 'Copié' : 'Copier'}</button>
			</div>
			<p class="muted small" style="margin: 0">
				Vérification : HMAC-SHA256 de <code>&lt;X-LibreDS-Timestamp&gt;.&lt;corps&gt;</code> avec ce secret, en hexadécimal, comparé à la valeur
				<code>v1=</code> de <code>X-LibreDS-Signature</code>. Refusez un horodatage de plus de 5 minutes.
				{#if shown.rotated}L’ancien secret signe aussi pendant 24 heures (deux valeurs <code>v1=</code>).{/if}
			</p>
			<div class="row" style="justify-content: flex-end"><button type="button" class="btnp" onclick={() => (shown = null)}>J’ai copié le secret</button></div>
		</div>
	</Modal>
{/if}

{#if confirm}
	<Modal title={confirm.kind === 'delete' ? 'Supprimer le webhook' : 'Nouveau secret'} onclose={() => (confirm = null)}>
		<div class="stack">
			{#if confirm.kind === 'delete'}
				<p style="margin: 0">
					<b>{confirm.hook.name || confirm.hook.url}</b> ne recevra plus d’événement ; ses envois en attente et leur historique sont supprimés.
				</p>
			{:else}
				<p style="margin: 0">
					Un nouveau secret signe les envois de <b>{confirm.hook.name || confirm.hook.url}</b>. L’ancien signe aussi pendant 24 heures : changez-le
					dans le service avant.
				</p>
			{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (confirm = null)}>Annuler</button>
				<button type="button" class={confirm.kind === 'delete' ? 'btn danger' : 'btnp'} disabled={busy} onclick={confirmed}>
					{confirm.kind === 'delete' ? 'Supprimer' : 'Créer un nouveau secret'}
				</button>
			</div>
		</div>
	</Modal>
{/if}

<style>
	.intro { margin-bottom: 14px; align-items: flex-end; }
	.empty h2 { margin: 0 0 6px; font-size: 16px; }
	.empty p { margin: 0; max-width: 700px; }
	.split { display: grid; grid-template-columns: minmax(0, 1.25fr) minmax(0, 1fr); gap: 16px; align-items: start; }
	@media (max-width: 1100px) { .split { grid-template-columns: 1fr; } }
	.list { overflow: hidden; }
	.name { font-weight: 500; }
	.url { overflow-wrap: anywhere; }
	.detail h3 { font-size: 14px; margin: 4px 0 0; }
	.kv { display: grid; grid-template-columns: 130px 1fr; gap: 6px 12px; margin: 0; font-size: 14px; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; min-width: 0; }
	.ev { display: inline-block; margin: 0 4px 4px 0; font-size: 12px; background: #f2f4f7; border-radius: 6px; padding: 1px 6px; }
	.scroll { overflow-x: auto; margin: 0 -4px; }
	.deliveries th, .deliveries td { vertical-align: top; padding-left: 8px; padding-right: 8px; }
	.deliveries .act { white-space: nowrap; text-align: right; }
	.two { display: grid; grid-template-columns: 1fr 2fr; gap: 12px; }
	@media (max-width: 640px) { .two { grid-template-columns: 1fr; } }
	.field { display: grid; gap: 4px; font-size: 13px; font-weight: 500; }
	.err { color: var(--danger); font-size: 13px; font-weight: 400; }
	.box { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin: 0; display: grid; gap: 8px; font-size: 14px; }
	.box legend { padding: 0 4px; font-weight: 500; font-size: 13px; }
	.families { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 6px 14px; }
	.check { align-items: flex-start; flex-wrap: nowrap; }
	.check input { margin-top: 3px; }
	details summary { cursor: pointer; color: var(--link); }
	.code-row { display: flex; gap: 8px; align-items: center; }
	.code-row code { flex: 1; min-width: 0; background: #f9fafb; border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; overflow-wrap: anywhere; }
	.secret { font-size: 15px; letter-spacing: 0.02em; }
</style>
