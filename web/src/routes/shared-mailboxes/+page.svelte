<script lang="ts">
	import { onMount } from 'svelte';
	import { api, type DirGroup, type DirUser, type MailboxAccess, type MailboxGrant, type SharedMailbox } from '#lib/api.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { aliasesDiffer, dirErrorText, parseAliases } from '#lib/directory.ts';
	import { formatDate } from '#lib/i18n.ts';
	import Modal from '#lib/components/Modal.svelte';

	let boxes = $state<SharedMailbox[] | null>(null);
	let error = $state('');
	let query = $state('');
	const canWrite = $derived(can('users.write'));

	async function load() {
		error = '';
		try {
			boxes = (await api<{ shared_mailboxes: SharedMailbox[] | null }>('GET', '/shared-mailboxes')).shared_mailboxes ?? [];
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	onMount(load);

	const shown = $derived.by(() => {
		const q = query.trim().toLowerCase();
		return (boxes ?? []).filter((b) => !q || [b.name, b.mail, ...b.aliases].some((v) => v.toLowerCase().includes(q)));
	});
	const accessLabels: Record<MailboxAccess, string> = { none: 'Aucun', read: 'Lecture', full: 'Accès complet' };
	const grantText = (g: MailboxGrant) =>
		[g.access !== 'none' ? accessLabels[g.access] : '', g.send_as ? 'envoyer en tant que' : ''].filter(Boolean).join(' + ');

	// ------------------------------------------------------- create / edit
	let editor = $state<{ box: SharedMailbox | null } | null>(null);
	let fName = $state('');
	let fMail = $state('');
	let fAliases = $state('');
	let fError = $state('');
	let busy = $state(false);

	function openEditor(box: SharedMailbox | null) {
		editor = { box };
		fName = box?.name ?? '';
		fMail = box?.mail ?? '';
		fAliases = (box?.aliases ?? []).join('\n');
		fError = '';
	}
	async function save(e: SubmitEvent) {
		e.preventDefault();
		if (!editor) return;
		busy = true;
		fError = '';
		const aliases = parseAliases(fAliases);
		try {
			const box = editor.box;
			if (box) {
				const body: Record<string, unknown> = {};
				if (fName.trim() !== box.name) body.name = fName.trim();
				if (fMail.trim().toLowerCase() !== box.mail) body.mail = fMail.trim();
				if (aliasesDiffer(aliases, box.aliases)) body.aliases = aliases;
				if (Object.keys(body).length) await api('PATCH', `/shared-mailboxes/${box.id}`, body);
				toast(`Boîte « ${fName.trim()} » enregistrée`);
			} else {
				const created = await api<SharedMailbox>('POST', '/shared-mailboxes', { name: fName.trim(), mail: fMail.trim(), aliases });
				toast(`Boîte « ${created.name} » créée : ajoutez maintenant ses membres`);
				editor = null;
				await load();
				openAccess(created);
				return;
			}
			editor = null;
			await load();
		} catch (err) {
			fError = dirErrorText(err, { aliases });
		} finally {
			busy = false;
		}
	}
	async function remove(box: SharedMailbox) {
		if (
			!window.confirm(
				`Supprimer la boîte partagée « ${box.name} » (${box.mail}) ? Le compte est supprimé de l’annuaire et ses accès retirés ; les messages restent sur le serveur de messagerie jusqu’à ce que vous les effaciez.`
			)
		)
			return;
		try {
			await api('DELETE', `/shared-mailboxes/${box.id}`);
			toast(`Boîte « ${box.name} » supprimée`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}

	// ------------------------------------------------------- access
	interface Row {
		principal_id: string;
		kind: 'user' | 'group';
		name: string;
		display_name: string;
		access: MailboxAccess;
		send_as: boolean;
		missing: boolean;
	}
	let access = $state<SharedMailbox | null>(null);
	let rows = $state<Row[]>([]);
	let users = $state<DirUser[] | null>(null);
	let groups = $state<DirGroup[]>([]);
	let pick = $state('');
	let aError = $state('');

	async function openAccess(box: SharedMailbox) {
		access = box;
		rows = box.grants.map((g) => ({ ...g, display_name: g.display_name ?? '', missing: !!g.missing }));
		pick = '';
		aError = '';
		if (!users) {
			try {
				const [u, g] = await Promise.all([api<{ users: DirUser[] }>('GET', '/users'), api<{ groups: DirGroup[] }>('GET', '/groups')]);
				users = (u.users ?? []).filter((x) => !x.shared_mailbox).sort((a, b) => a.display_name.localeCompare(b.display_name, 'fr'));
				groups = (g.groups ?? []).sort((a, b) => a.name.localeCompare(b.name, 'fr'));
			} catch (err) {
				aError = dirErrorText(err);
			}
		}
	}
	const candidates = $derived.by(() => {
		const q = pick.trim().toLowerCase();
		if (q.length < 1) return [];
		const taken = new Set(rows.map((r) => r.principal_id.toLowerCase()));
		const gs = groups
			.filter((g) => !taken.has(g.id.toLowerCase()) && [g.name, g.mail, g.description].some((v) => v?.toLowerCase().includes(q)))
			.map((g) => ({ principal_id: g.id, kind: 'group' as const, name: g.name, display_name: g.description }));
		const us = (users ?? [])
			.filter((u) => !taken.has(u.id.toLowerCase()) && [u.display_name, u.login, u.mail].some((v) => v?.toLowerCase().includes(q)))
			.map((u) => ({ principal_id: u.id, kind: 'user' as const, name: u.login, display_name: u.display_name }));
		return [...gs, ...us].slice(0, 12);
	});
	function add(c: { principal_id: string; kind: 'user' | 'group'; name: string; display_name: string }) {
		rows = [...rows, { ...c, access: 'full', send_as: false, missing: false }];
		pick = '';
	}
	async function saveAccess() {
		if (!access) return;
		busy = true;
		aError = '';
		try {
			const kept = rows.filter((r) => !r.missing && (r.access !== 'none' || r.send_as));
			await api('PUT', `/shared-mailboxes/${access.id}/access`, {
				grants: kept.map((r) => ({ principal_id: r.principal_id, access: r.access, send_as: r.send_as }))
			});
			toast(`Membres et accès de « ${access.name} » enregistrés`);
			access = null;
			await load();
		} catch (err) {
			aError = dirErrorText(err);
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head><title>Boîtes partagées — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Identités / Boîtes partagées</div>
		<h1>Boîtes partagées</h1>
		<p>
			Une adresse commune (contact@, compta@…) que plusieurs personnes lisent dans leur propre messagerie, avec leur compte. La boîte est un
			compte désactivé de l’annuaire, sans mot de passe utilisable : personne ne s’y connecte. Les droits (lecture, accès complet, envoi en tant
			que la boîte) sont donnés à des utilisateurs ou à des groupes, et appliqués par le serveur de messagerie.
		</p>
		<p>
			Les membres s’ajoutent après la création : la fenêtre <b>Membres et accès</b> s’ouvre aussitôt, puis reste accessible par le bouton du même nom
			sur la ligne de la boîte.
		</p>
	</div>
	{#if canWrite}<button type="button" class="btnp" onclick={() => openEditor(null)}>+ Nouvelle boîte</button>{/if}
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

{#if boxes}
	{#if boxes.length > 5}
		<input class="inp" type="search" style="max-width: 320px; margin-bottom: 10px" placeholder="Rechercher une boîte…" aria-label="Rechercher une boîte" bind:value={query} />
	{/if}
	<section class="card">
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 760px">
				<thead>
					<tr><th>Boîte</th><th>Adresses</th><th>Membres et accès</th><th>Créée</th>{#if canWrite}<th></th>{/if}</tr>
				</thead>
				<tbody>
					{#each shown as b (b.id)}
						<tr>
							<td><b>{b.name}</b><div class="muted small mono">{b.login}</div></td>
							<td>
								<span class="mono small">{b.mail}</span>
								{#each b.aliases as a (a)}<div class="muted small mono">{a}</div>{/each}
							</td>
							<td class="small">
								{#each b.grants as g (g.principal_id)}
									<div class:missing={g.missing}>
										{#if g.kind === 'group'}<span class="chip">groupe</span>{/if}
										{g.kind === 'group' ? g.name : g.display_name || g.name}
										<span class="muted">— {grantText(g)}</span>
									</div>
								{:else}
									<span class="chip warn">Aucun membre</span>
									<div class="muted">Personne ne lit cette boîte.</div>
								{/each}
								{#if b.grants.length}<div class="muted">{b.members} personne{b.members > 1 ? 's' : ''} en tout</div>{/if}
							</td>
							<td class="small" style="white-space: nowrap">{formatDate(b.created)}</td>
							{#if canWrite}
								<td style="text-align: right; white-space: nowrap">
									<button type="button" class="btn sm" onclick={() => openAccess(b)}>Membres et accès</button>
									<button type="button" class="lnk" onclick={() => openEditor(b)}>Modifier</button> ·
									<button type="button" class="lnk bad-t" onclick={() => remove(b)}>Supprimer</button>
								</td>
							{/if}
						</tr>
					{:else}
						<tr>
							<td colspan="5" class="muted small">
								{#if boxes.length}
									Aucune boîte ne correspond.
								{:else}
									Aucune boîte partagée. Créez-en une avec « + Nouvelle boîte » : la fenêtre <b>Membres et accès</b> s’ouvre ensuite pour y ajouter
									les utilisateurs ou les groupes qui la lisent.
								{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>

	<section class="card" style="margin-top: 16px; padding: 16px">
		<h2 style="margin-top: 0">Serveur de messagerie</h2>
		<p class="small">
			Le serveur lit les boîtes et leurs droits avec la commande <code>libreds mail-sync</code> (paquet <code>libreds</code>), lancée chaque minute
			par un minuteur systemd. Elle utilise le jeton du client d’authentification déjà configuré dans <code>/etc/libreds/auth-check.conf</code>
			(usage « Messagerie (IMAP) »), pose les droits IMAP par <code>doveadm acl</code> (Dovecot, extension <code>acl</code> et espace de noms
			partagé) et écrit la table des expéditeurs autorisés de Postfix (<code>smtpd_sender_login_maps</code>).
		</p>
		<p class="small muted" style="margin-bottom: 0">
			Les comptes des boîtes sont désactivés : la recherche LDAP de Postfix qui livre le courrier doit les inclure (base de recherche = l’OU
			«&nbsp;Boîtes partagées&nbsp;»). Configuration complète : <span class="mono">docs/messagerie.md</span>, section «&nbsp;Boîtes partagées&nbsp;».
		</p>
	</section>
{/if}

{#if editor}
	<Modal title={editor.box ? `Modifier « ${editor.box.name} »` : 'Nouvelle boîte partagée'} onclose={() => (editor = null)}>
		<form class="stack" onsubmit={save}>
			<label class="field">Nom affiché<input class="inp" bind:value={fName} maxlength="64" placeholder="Contact" required /></label>
			<label class="field"
				>Adresse e-mail<input class="inp" type="email" bind:value={fMail} maxlength="254" placeholder="contact@entreprise.fr" required /></label
			>
			<label class="field"
				>Alias (un par ligne, facultatif)<textarea class="inp" rows="3" bind:value={fAliases} placeholder="accueil@entreprise.fr"></textarea></label
			>
			{#if !editor.box}
				<p class="muted small" style="margin: 0">
					Le compte est créé désactivé dans l’OU « Boîtes partagées » (créée au premier usage), avec un mot de passe aléatoire que personne ne
					connaît. Étape suivante : ajouter ses membres.
				</p>
			{/if}
			{#if fError}<div class="alert error">{fError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (editor = null)}>Annuler</button>
				<button type="submit" class="btnp" disabled={busy || !fName.trim() || !fMail.trim()}>{editor.box ? 'Enregistrer' : 'Créer et ajouter des membres'}</button>
			</div>
		</form>
	</Modal>
{/if}

{#if access}
	<Modal title={`Membres et accès de « ${access.name} »`} wide onclose={() => (access = null)}>
		<div class="stack">
			<p class="muted small" style="margin: 0">
				Ajoutez les utilisateurs ou les groupes qui lisent la boîte, puis choisissez leur droit. <b>Lecture</b> : lire et marquer comme lu. <b>Accès complet</b> : aussi classer, supprimer, créer des dossiers. <b>Envoyer en tant que</b> :
				écrire avec l’adresse <span class="mono">{access.mail}</span> comme expéditeur. Un groupe donne ses droits à ses membres actifs, groupes
				imbriqués compris ; une personne présente plusieurs fois garde le droit le plus large.
			</p>
			<div class="picker">
				<input class="inp" type="search" placeholder="Ajouter un utilisateur ou un groupe…" aria-label="Ajouter un utilisateur ou un groupe" bind:value={pick} />
				{#if candidates.length}
					<ul class="cands">
						{#each candidates as c (c.principal_id)}
							<li>
								<button type="button" onclick={() => add(c)}>
									{#if c.kind === 'group'}<span class="chip">groupe</span> {c.name}{#if c.display_name}<span class="muted small"> — {c.display_name}</span>{/if}
									{:else}{c.display_name || c.name} <span class="muted small mono">{c.name}</span>{/if}
								</button>
							</li>
						{/each}
					</ul>
				{/if}
			</div>
			<div class="grants">
				{#each rows as r, i (r.principal_id)}
					<div class="grant" class:missing={r.missing}>
						<div class="who">
							{#if r.kind === 'group'}<span class="chip">groupe</span> <b>{r.name}</b>
							{:else}<b>{r.display_name || r.name}</b> <span class="muted small mono">{r.name}</span>{/if}
							{#if r.missing}<div class="small bad-t">Introuvable dans l’annuaire : sera retiré</div>{/if}
						</div>
						<select class="inp" bind:value={rows[i].access} disabled={r.missing} aria-label="Droits de {r.name} sur les messages">
							<option value="none">Aucun droit sur les messages</option>
							<option value="read">Lecture</option>
							<option value="full">Accès complet</option>
						</select>
						<label class="row small send"><input type="checkbox" bind:checked={rows[i].send_as} disabled={r.missing} /> Envoyer en tant que</label>
						<button type="button" class="lnk bad-t" onclick={() => (rows = rows.filter((x) => x !== r))}>Retirer</button>
					</div>
				{:else}
					<p class="muted small" style="margin: 0">Personne n’a accès à cette boîte.</p>
				{/each}
			</div>
			{#if aError}<div class="alert error">{aError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (access = null)}>Annuler</button>
				<button type="button" class="btnp" disabled={busy} onclick={saveAccess}>Enregistrer</button>
			</div>
		</div>
	</Modal>
{/if}

<style>
	.bad-t { color: var(--danger); }
	.missing { opacity: 0.6; }
	.grants { display: grid; border-top: 1px solid var(--border); }
	.grant {
		display: grid; grid-template-columns: minmax(0, 1fr) 210px max-content max-content; gap: 8px 16px;
		align-items: center; padding: 10px 0; border-bottom: 1px solid var(--border); font-size: 13px;
	}
	.send { gap: 6px; white-space: nowrap; }
	@media (max-width: 760px) {
		.grant { grid-template-columns: minmax(0, 1fr) max-content; }
		.grant .who { grid-column: 1 / -1; }
		.grant select { grid-column: 1 / -1; }
	}
	.picker { position: relative; }
	.cands {
		list-style: none; margin: 4px 0 0; padding: 4px; border: 1px solid var(--border); border-radius: 8px;
		background: var(--surface); max-height: 240px; overflow-y: auto;
	}
	.cands button {
		font: inherit; font-size: 13px; width: 100%; text-align: left; border: 0; background: none; padding: 6px 8px;
		border-radius: 6px; cursor: pointer; color: var(--text);
	}
	.cands button:hover, .cands button:focus-visible { background: var(--accent-bg); }
</style>
