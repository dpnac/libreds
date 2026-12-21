<script lang="ts">
	import { onMount } from 'svelte';
	import { api, ApiError, type DirGroup, type DirOU, type DirUser } from '#lib/api.ts';
	import { auth, can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { dirErrorText, ouPath, ouTree, sameDN } from '#lib/directory.ts';
	import Modal from '#lib/components/Modal.svelte';

	let ous = $state<DirOU[]>([]);
	let users = $state<DirUser[]>([]);
	let groups = $state<DirGroup[]>([]);
	let loaded = $state(false);
	let notReady = $state(false);
	let error = $state('');
	let showContainers = $state(false);

	const org = $derived(auth.session?.organization);
	const base = $derived(org ? org.ad_domain.split('.').map((p) => 'DC=' + p).join(',') : '');
	const tree = $derived(ouTree(ous, base).filter((x) => showContainers || !x.ou.container));
	const canWrite = $derived(can('users.write'));
	// The default layout cannot be renamed, moved or deleted.
	const isDefault = (o: DirOU) => o.builtin || o.container || ['Utilisateurs', 'Groupes'].some((n) => sameDN(o.dn, `OU=${n},${base}`));

	async function load() {
		try {
			const [o, u, g] = await Promise.all([
				api<{ ous: DirOU[] }>('GET', '/ous'),
				api<{ users: DirUser[] }>('GET', '/users'),
				api<{ groups: DirGroup[] }>('GET', '/groups')
			]);
			ous = o.ous;
			users = u.users;
			groups = g.groups;
			notReady = false;
			error = '';
		} catch (e) {
			if (e instanceof ApiError && e.code === 'directory_not_ready') notReady = true;
			else error = dirErrorText(e);
		} finally {
			loaded = true;
		}
	}
	onMount(load);

	const count = (o: DirOU) => ({
		users: users.filter((u) => sameDN(u.ou, o.dn)).length,
		groups: groups.filter((g) => sameDN(g.ou, o.dn)).length
	});

	// Create or edit.
	let form = $state<{ ou: DirOU | null; name: string; parent: string; description: string } | null>(null);
	let fError = $state('');
	const openCreate = (parent = `OU=Utilisateurs,${base}`) => ((form = { ou: null, name: '', parent, description: '' }), (fError = ''));
	const openEdit = (o: DirOU) => ((form = { ou: o, name: o.name, parent: o.parent, description: o.description }), (fError = ''));
	// An OU cannot move below itself.
	const parents = $derived(
		ouTree(ous, base).filter((x) => !x.ou.container && !(form?.ou && (sameDN(x.ou.dn, form.ou.dn) || x.ou.dn.toLowerCase().endsWith(',' + form.ou.dn.toLowerCase()))))
	);

	async function save(e: SubmitEvent) {
		e.preventDefault();
		fError = '';
		const f = form!;
		try {
			if (f.ou) {
				await api('PATCH', `/ous/${f.ou.id}`, { name: f.name, description: f.description, parent: f.parent });
				toast(`Unité ${f.name} enregistrée`);
			} else {
				await api('POST', '/ous', { name: f.name, parent: f.parent, description: f.description });
				toast(`Unité ${f.name} créée`);
			}
			form = null;
			await load();
		} catch (err) {
			fError = dirErrorText(err);
		}
	}

	async function remove(o: DirOU) {
		if (!window.confirm(`Supprimer l’unité ${o.name} ? Elle doit être vide ; elle reste restaurable depuis la corbeille.`)) return;
		error = '';
		try {
			await api('DELETE', `/ous/${o.id}`);
			toast(`Unité ${o.name} supprimée`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
</script>

<svelte:head><title>Unités d’organisation — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Unités d’organisation</h1>
		<p>Arborescence {base ? 'OU=…,' + base : ''}</p>
	</div>
	{#if canWrite && loaded && !notReady}<button type="button" class="btnp" onclick={() => openCreate()}>+ Nouvelle unité</button>{/if}
</div>

{#if notReady}
	<div class="alert info">Le domaine n’est pas encore installé. Rendez-vous sur <a href="/controllers">Contrôleurs de domaine</a> pour créer le domaine.</div>
{/if}
{#if error}<div class="alert error" style="margin-top: 12px">{error}</div>{/if}

{#if loaded && !notReady}
	<div class="row tools">
		<label class="row small muted"><input type="checkbox" bind:checked={showContainers} /> Conteneurs intégrés (Users, Computers…)</label>
	</div>
	<section class="card" style="overflow-x: auto">
		<table class="t">
			<thead><tr><th class="c-ou">OU</th><th class="hide-m c-dn">Chemin LDAP</th><th class="c-n">Utilisateurs</th><th class="hide-m c-n">Groupes</th><th class="c-act"></th></tr></thead>
			<tbody>
				{#each tree as { ou, depth } (ou.id)}
					{@const n = count(ou)}
					<tr>
						<td>
							<div style="padding-left: {depth * 20}px">
								<b>{ou.name}</b>{#if ou.container}<span class="chip" style="margin-left: 6px">Conteneur</span>{/if}
								{#if ou.description}<div class="muted small">{ou.description}</div>{/if}
							</div>
						</td>
						<td class="hide-m mono small dn">{#each ou.dn.split(',') as part, i (i)}{i ? ',' : ''}<wbr />{part}{/each}</td>
						<td>{n.users}</td>
						<td class="hide-m">{n.groups}</td>
						<td class="c-act">
							{#if canWrite}
								<!-- One slot per action, kept (hidden) when it does not apply, so the buttons line up from row to row. -->
								<div class="acts">
									{#if !ou.container}
										<button type="button" class="btn sm" onclick={() => openCreate(ou.dn)} title="Créer une unité dans {ou.name}">+ Sous-unité</button>
									{:else}
										<span class="btn sm slot" aria-hidden="true">+ Sous-unité</span>
									{/if}
									{#if !isDefault(ou)}
										<button type="button" class="btn sm" onclick={() => openEdit(ou)}>Modifier</button>
										<button type="button" class="btn sm danger" onclick={() => remove(ou)}>Supprimer</button>
									{:else}
										<span class="btn sm slot" aria-hidden="true">Modifier</span>
										<span class="btn sm danger slot" aria-hidden="true">Supprimer</span>
									{/if}
								</div>
							{/if}
						</td>
					</tr>
				{:else}
					<tr><td colspan="5" class="muted">Aucune unité d’organisation.</td></tr>
				{/each}
			</tbody>
		</table>
	</section>
{/if}

{#if form}
	<Modal title={form.ou ? `Modifier ${form.ou.name}` : 'Nouvelle unité d’organisation'} onclose={() => (form = null)}>
		<form class="stack" onsubmit={save}>
			<label class="field">Nom<input class="inp" bind:value={form.name} required autocomplete="off" /></label>
			<label class="field">Dans
				<select class="inp" bind:value={form.parent}>
					<option value={base}>Racine du domaine</option>
					{#each parents as { ou, depth } (ou.id)}<option value={ou.dn}>{'   '.repeat(depth + 1)}{ou.name}</option>{/each}
				</select>
			</label>
			<label class="field">Description<input class="inp" bind:value={form.description} /></label>
			<div class="muted small mono dn">OU={form.name || '…'},{form.parent}</div>
			{#if form.ou && form.parent !== form.ou.parent}<div class="alert info">L’unité sera déplacée vers {ouPath(form.parent, base)} avec tout son contenu.</div>{/if}
			{#if fError}<div class="alert error">{fError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (form = null)}>Annuler</button>
				<button type="submit" class="btnp">{form.ou ? 'Enregistrer' : 'Créer'}</button>
			</div>
		</form>
	</Modal>
{/if}

<style>
	.tools { margin: 18px 0 14px; }
	.dn { word-break: break-all; }
	/* A path wraps after a comma (<wbr>), not inside a name. */
	td.dn { word-break: normal; overflow-wrap: anywhere; }
	/* Fixed shares, so that showing the containers does not move the columns. */
	.t .c-ou { width: 28%; }
	.t .c-dn { width: 38%; }
	.t .c-n { width: 8%; white-space: nowrap; }
	.t .c-act { width: 1%; white-space: nowrap; }
	.acts { display: flex; gap: 6px; justify-content: flex-end; }
	.slot { visibility: hidden; }
</style>
