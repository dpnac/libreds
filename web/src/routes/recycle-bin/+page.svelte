<script lang="ts">
	import { onMount } from 'svelte';
	import { ApiError, api, type DeletedKind, type DeletedObject, type DirOU, type RecycleBin, type RestoreResult, type RestoreWarning } from '#lib/api.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { baseDN, dirErrorText, ouPath, ouTree } from '#lib/directory.ts';
	import { errorMessage, formatDate, relative } from '#lib/i18n.ts';
	import Modal from '#lib/components/Modal.svelte';
	import CodeInput from '#lib/components/CodeInput.svelte';

	let bin = $state<RecycleBin | null>(null);
	let error = $state('');
	let query = $state('');
	let kind = $state<'' | DeletedKind>('');
	const canPurge = $derived(can('recycle_bin.purge'));

	async function load() {
		error = '';
		try {
			bin = await api<RecycleBin>('GET', '/recycle-bin');
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	onMount(load);

	const objects = $derived(bin?.objects ?? []);
	const counts = $derived({
		user: objects.filter((o) => o.kind === 'user').length,
		group: objects.filter((o) => o.kind === 'group').length,
		ou: objects.filter((o) => o.kind === 'ou').length
	});
	const shown = $derived.by(() => {
		const q = query.trim().toLowerCase();
		return objects.filter(
			(o) =>
				(!kind || o.kind === kind) &&
				(!q || [o.name, o.login, o.display_name, o.mail, o.deleted_by].some((v) => v?.toLowerCase().includes(q)))
		);
	});

	const kindLabels: Record<DeletedKind, string> = { user: 'Utilisateur', group: 'Groupe', ou: 'Unité d’organisation' };
	const daysLeft = (o: DeletedObject) => Math.max(0, Math.ceil((new Date(o.restorable_until).getTime() - Date.now()) / 86_400_000));
	const title = (o: DeletedObject) => (o.kind === 'user' ? o.display_name || o.name : o.name);
	// Restoring needs the permission of the object's page, and admins.write
	// for an object that was in an administration group.
	const canRestore = (o: DeletedObject) =>
		can(o.kind === 'group' ? 'groups.write' : 'users.write') && (!o.privileged || can('admins.write'));

	// ------------------------------------------------------------ restore
	let restoring = $state<DeletedObject | null>(null);
	let ous = $state<DirOU[] | null>(null);
	let target = $state(''); // '' = where it was
	let rError = $state('');
	let busy = $state(false);
	let result = $state<{ o: DeletedObject; r: RestoreResult } | null>(null);
	let copied = $state(false);

	const base = $derived(ous?.length ? baseDN(ous[0].dn) : '');
	const parentGone = $derived(!!restoring?.parent_id);
	const parentInBin = $derived(restoring?.parent_id ? objects.find((x) => x.id === restoring!.parent_id) : undefined);

	async function openRestore(o: DeletedObject) {
		restoring = o;
		target = '';
		rError = '';
		if (!ous) {
			try {
				ous = (await api<{ ous: DirOU[] }>('GET', '/ous')).ous ?? [];
			} catch (err) {
				rError = dirErrorText(err);
			}
		}
	}
	async function restore(e: SubmitEvent) {
		e.preventDefault();
		if (!restoring) return;
		const o = restoring;
		busy = true;
		rError = '';
		try {
			const r = await api<RestoreResult>('POST', `/recycle-bin/${o.id}/restore`, target ? { ou: target } : {});
			restoring = null;
			copied = false;
			if (r.password || r.warnings?.length) result = { o, r };
			else toast(`${kindLabels[o.kind]} « ${title(o)} » restauré${o.kind === 'ou' ? 'e' : ''}`);
			await load();
		} catch (err) {
			if (err instanceof ApiError && err.code === 'parent_missing') {
				const p = (err.details as { parent?: { name: string } } | undefined)?.parent;
				rError = p
					? `L’unité « ${p.name} » qui le contenait est elle aussi dans la corbeille : restaurez-la d’abord, ou choisissez une autre unité.`
					: errorMessage(err);
			} else rError = dirErrorText(err);
		} finally {
			busy = false;
		}
	}
	function restoreParentFirst() {
		const p = parentInBin;
		restoring = null;
		if (p) openRestore(p);
	}
	async function copy(text: string) {
		await navigator.clipboard.writeText(text);
		copied = true;
	}
	const warningText = (w: RestoreWarning) =>
		({
			address_taken: `Adresse ${w.value} utilisée par un autre objet : non reprise.`,
			upn_taken: `Nom de connexion (UPN) ${w.value} utilisé par un autre compte : non repris.`,
			manager_missing: `Responsable ${w.value || ''} introuvable : non repris.`,
			group_missing: `Groupe ${w.value} supprimé entre-temps : appartenance non reprise.`,
			group_managed: `Groupe ${w.value} géré par une règle d’adhésion automatique : la règle décide.`,
			member_missing: `Membre ${w.value} introuvable : non repris.`
		})[w.code] ?? w.code;

	// ------------------------------------------------------------ forget
	let forgetting = $state<DeletedObject | null>(null);
	let code = $state('');
	let fError = $state('');

	function openForget(o: DeletedObject) {
		forgetting = o;
		code = '';
		fError = '';
	}
	async function forget(e?: SubmitEvent) {
		e?.preventDefault();
		if (!forgetting || busy || !code.trim()) return;
		const o = forgetting;
		busy = true;
		fError = '';
		try {
			await api('POST', `/recycle-bin/${o.id}/forget`, { current_code: code.trim() });
			forgetting = null;
			toast(`« ${title(o)} » supprimé définitivement`);
			await load();
		} catch (err) {
			fError = errorMessage(err);
			code = '';
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head><title>Corbeille — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Identités / Corbeille</div>
		<h1>Corbeille</h1>
		<p>
			Les utilisateurs, groupes et unités d’organisation supprimés restent dans l’annuaire pendant {bin?.lifetime_days ?? 180} jours. Restaurés, ils
			retrouvent le même identifiant de sécurité (SID) : droits sur les fichiers et partages compris. LibreDS remet aussi les attributs, les groupes,
			les membres et les accès aux boîtes partagées qu’il a notés au moment de la suppression.
		</p>
	</div>
</div>

<div class="cards">
	<section class="card pad">
		<h2>Conservation</h2>
		<p class="big">{bin?.lifetime_days ?? 180} jours</p>
		<p class="muted small">Durée de vie des objets supprimés de l’annuaire (tombstoneLifetime). Au-delà, Samba les efface.</p>
	</section>
	<section class="card pad">
		<h2>Restauration</h2>
		<p class="small">
			Attributs, groupes et accès repris. Un compte reçoit un <b>nouveau mot de passe temporaire</b> (l’ancien n’est pas conservé) et n’est
			réactivé que s’il l’était.
		</p>
		<p class="muted small">Mots de passe d’application, clés SSH, cartes à puce et sessions, révoqués à la suppression, ne reviennent pas.</p>
	</section>
	<section class="card pad">
		<h2>Suppression définitive</h2>
		<p class="small">Administrateur global, avec un code de double authentification. L’objet n’est plus restaurable depuis la console.</p>
		<p class="muted small">Une trace reste dans le journal d’audit.</p>
	</section>
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

{#if bin}
	<div class="row filters">
		<div class="seg" role="group" aria-label="Type d’objet">
			<button type="button" class:on={kind === ''} onclick={() => (kind = '')}>Tous <span class="muted">{objects.length}</span></button>
			<button type="button" class:on={kind === 'user'} onclick={() => (kind = 'user')}>Utilisateurs <span class="muted">{counts.user}</span></button>
			<button type="button" class:on={kind === 'group'} onclick={() => (kind = 'group')}>Groupes <span class="muted">{counts.group}</span></button>
			<button type="button" class:on={kind === 'ou'} onclick={() => (kind = 'ou')}>OU <span class="muted">{counts.ou}</span></button>
		</div>
		<input class="inp" type="search" style="max-width: 280px" placeholder="Rechercher…" aria-label="Rechercher un objet supprimé" bind:value={query} />
	</div>
	<section class="card">
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 820px">
				<thead>
					<tr><th>Objet</th><th>Type</th><th>Supprimé par</th><th>Quand</th><th>Restaurable encore</th><th></th></tr>
				</thead>
				<tbody>
					{#each shown as o (o.id)}
						{@const left = daysLeft(o)}
						<tr>
							<td>
								<b>{title(o)}</b>
								{#if o.login && o.login !== title(o)}<span class="muted small mono"> {o.login}</span>{/if}
								{#if o.mail}<div class="muted small mono">{o.mail}</div>{/if}
								<div class="chips">
									{#if o.shared_mailbox}<span class="chip">boîte partagée</span>{/if}
									{#if o.privileged}<span class="chip warn" title="Était dans un groupe d’administration : restauration réservée aux administrateurs des comptes privilégiés">privilégié</span>{/if}
									{#if !o.kept}<span class="chip" title="Supprimé hors de LibreDS : seuls le nom et le SID reviennent">sans attributs</span>{/if}
									{#if o.kind !== 'ou' && o.kept && o.groups}<span class="muted small">{o.groups} groupe{o.groups > 1 ? 's' : ''}</span>{/if}
									{#if o.kind === 'group' && o.kept}<span class="muted small">{o.members} membre{o.members > 1 ? 's' : ''}</span>{/if}
								</div>
								{#if o.parent_id}<div class="small warn-t">Dans « {o.parent_name || 'une unité supprimée'} », supprimée elle aussi</div>{/if}
							</td>
							<td class="small">{kindLabels[o.kind]}</td>
							<td class="small">{o.deleted_by || '—'}</td>
							<td class="small" style="white-space: nowrap" title={formatDate(o.deleted_at)}>{relative(o.deleted_at)}</td>
							<td><span class="chip {left <= 30 ? 'warn' : ''}">{left} j</span></td>
							<td style="text-align: right; white-space: nowrap">
								{#if canRestore(o)}<button type="button" class="btn sm" onclick={() => openRestore(o)}>Restaurer</button>{/if}
								{#if canPurge}<button type="button" class="lnk bad-t" onclick={() => openForget(o)}>Supprimer définitivement</button>{/if}
							</td>
						</tr>
					{:else}
						<tr>
							<td colspan="6" class="muted small">
								{#if objects.length}Aucun objet ne correspond.{:else}La corbeille est vide.{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/if}

{#if restoring}
	{@const o = restoring}
	<Modal title={`Restaurer « ${title(o)} »`} onclose={() => (restoring = null)}>
		<form class="stack" onsubmit={restore}>
			{#if o.kept}
				<p class="small" style="margin: 0">
					{#if o.kind === 'user'}
						Le compte revient avec son SID, ses attributs, ses {o.groups} groupe{o.groups > 1 ? 's' : ''} et ses accès aux boîtes partagées.
						{#if o.shared_mailbox}Boîte partagée : elle reste désactivée, sans mot de passe utilisable.{:else}Un mot de passe temporaire vous sera
							affiché une fois ; le compte {o.enabled ? 'sera réactivé' : 'restera désactivé, comme avant sa suppression'}.{/if}
					{:else if o.kind === 'group'}
						Le groupe revient avec son SID, sa description, ses adresses, ses {o.members} membre{o.members > 1 ? 's' : ''} et ses groupes parents.
					{:else}
						L’unité revient avec sa description. Les objets qu’elle contenait se restaurent ensuite un par un.
					{/if}
				</p>
			{:else}
				<p class="small" style="margin: 0">
					Supprimé hors de LibreDS : seuls le nom{o.kind !== 'ou' ? ', l’identifiant et le SID' : ''} reviennent, sans attributs ni groupes.
					{#if o.kind === 'user'}Un mot de passe temporaire vous sera affiché une fois.{/if}
				</p>
			{/if}
			<label class="field"
				>Emplacement
				<select class="inp" bind:value={target}>
					<option value="" disabled={parentGone}>
						{parentGone ? `Emplacement d’origine (« ${o.parent_name || 'unité supprimée'} », dans la corbeille)` : `Emplacement d’origine : ${base ? ouPath(o.last_known_parent, base) : o.last_known_parent}`}
					</option>
					{#each ouTree(ous ?? [], base) as { ou, depth } (ou.id)}
						{#if ou.id !== o.id}<option value={ou.dn}>{'\u00a0\u00a0'.repeat(depth)}{ou.name}</option>{/if}
					{/each}
				</select>
			</label>
			{#if parentGone && parentInBin}
				<div class="alert warn small">
					L’unité « {parentInBin.name} » qui le contenait est elle aussi dans la corbeille.
					{#if canRestore(parentInBin)}<button type="button" class="lnk" onclick={restoreParentFirst}>La restaurer d’abord</button>, ou choisissez une autre
						unité.{:else}Choisissez une autre unité.{/if}
				</div>
			{/if}
			{#if rError}<div class="alert error">{rError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (restoring = null)}>Annuler</button>
				<button type="submit" class="btnp" disabled={busy || (parentGone && !target)}>Restaurer</button>
			</div>
		</form>
	</Modal>
{/if}

{#if result}
	{@const r = result.r}
	<Modal title={`« ${title(result.o)} » restauré${result.o.kind === 'ou' ? 'e' : ''}`} onclose={() => (result = null)}>
		<div class="stack">
			{#if r.user}
				<dl class="kv small">
					<dt>Identifiant</dt><dd class="mono">{r.user.login}</dd>
					{#if r.user.mail}<dt>E-mail</dt><dd>{r.user.mail}</dd>{/if}
					<dt>État</dt><dd>{r.user.enabled ? 'Actif' : 'Désactivé'}</dd>
				</dl>
			{/if}
			{#if r.password}
				{#if r.must_change_password}
					<p style="margin: 0">Mot de passe temporaire, à changer à la première connexion. À transmettre par un canal sûr ; il ne sera plus affiché :</p>
				{:else}
					<p style="margin: 0">Compte de service : nouveau mot de passe actif tout de suite, à reporter dans l’application. Il ne sera plus affiché :</p>
				{/if}
				<code class="otp">{r.password}</code>
				<div class="row"><button type="button" class="btn" onclick={() => copy(r.password!)}>{copied ? 'Copié' : 'Copier'}</button></div>
			{/if}
			{#if r.warnings?.length}
				<div class="alert warn small">
					<b>Non repris :</b>
					<ul>
						{#each r.warnings as w, i (i)}<li>{warningText(w)}</li>{/each}
					</ul>
				</div>
			{/if}
			<div class="row" style="justify-content: flex-end"><button type="button" class="btnp" onclick={() => (result = null)}>Terminé</button></div>
		</div>
	</Modal>
{/if}

{#if forgetting}
	{@const o = forgetting}
	<Modal title={`Supprimer définitivement « ${title(o)} »`} onclose={() => (forgetting = null)}>
		<form class="stack" onsubmit={forget}>
			<p class="small" style="margin: 0">
				LibreDS efface ce qu’il avait gardé de l’objet ({kindLabels[o.kind].toLowerCase()}) et le retire de la corbeille : il ne pourra plus être
				restauré depuis la console. Samba ne permet pas d’effacer plus tôt l’objet supprimé lui-même (nom, SID) : l’annuaire l’efface seul à la fin
				de sa durée de conservation. Une trace reste dans le journal d’audit.
			</p>
			<p class="small" style="margin: 0">Confirmez avec un code de votre application d’authentification (ou un code de secours) :</p>
			<CodeInput bind:value={code} recovery autosubmit={false} disabled={busy} label="Code de vérification" />
			{#if fError}<div class="alert error">{fError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (forgetting = null)}>Annuler</button>
				<button type="submit" class="btn danger" disabled={busy || !code.trim()}>Supprimer définitivement</button>
			</div>
		</form>
	</Modal>
{/if}

<style>
	.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; margin-bottom: 16px; }
	.pad { padding: 14px 16px; }
	.pad h2 { margin: 0 0 6px; font-size: 14px; }
	.pad p { margin: 0 0 6px; }
	.big { font-size: 22px; font-weight: 600; }
	.filters { justify-content: space-between; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; }
	.seg { display: inline-flex; border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
	.seg button { font: inherit; font-size: 13px; border: 0; background: var(--surface); padding: 6px 12px; cursor: pointer; color: var(--text); }
	.seg button + button { border-left: 1px solid var(--border); }
	.seg button.on { background: var(--accent-bg); font-weight: 600; }
	.chips { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-top: 2px; }
	.chips:empty { display: none; }
	.bad-t { color: var(--danger); margin-left: 12px; }
	.kv { display: grid; grid-template-columns: max-content 1fr; gap: 4px 14px; margin: 0; }
	.kv dt { color: var(--muted, #667085); }
	.kv dd { margin: 0; }
	.warn-t { color: var(--warn); }
	.otp { font-size: 20px; background: #f9fafb; border: 1px solid var(--line); border-radius: 8px; padding: 12px; text-align: center; letter-spacing: 0.06em; }
	ul { margin: 4px 0 0; padding-left: 18px; }
</style>
