<script lang="ts">
	import { onMount } from 'svelte';
	import { api, type AccessRule, type Device, type DirGroup } from '#lib/api.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import Modal from '#lib/components/Modal.svelte';

	// kind: who may open a session (hbac) or use sudo (sudo).
	let { kind }: { kind: 'hbac' | 'sudo' } = $props();
	const sudo = $derived(kind === 'sudo');

	let rules = $state<AccessRule[] | null>(null);
	let devices = $state<Device[]>([]);
	let groups = $state<DirGroup[]>([]);
	let error = $state('');
	const canWrite = $derived(can('policies.write'));

	async function load() {
		error = '';
		try {
			const [r, d] = await Promise.all([
				api<{ rules: AccessRule[] | null }>('GET', `/policies/${kind}`),
				api<{ devices: Device[] | null }>('GET', '/devices')
			]);
			rules = r.rules ?? [];
			devices = d.devices ?? [];
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	onMount(load);

	const deviceName = (id: string) => devices.find((d) => d.id === id)?.name ?? id;
	const hostsText = (r: AccessRule) => (r.all_hosts ? 'Tous les ordinateurs' : r.hosts.length ? r.hosts.map(deviceName).join(', ') : 'Aucun ordinateur');

	// ------------------------------------------------------- editor
	let open = $state(false);
	let edit = $state<AccessRule | null>(null);
	let fName = $state('');
	let fDescription = $state('');
	let fGroups = $state<string[]>([]);
	let fAll = $state(true);
	let fHosts = $state<string[]>([]);
	let fNoPassword = $state(false);
	let fEnabled = $state(true);
	let fError = $state('');
	let gQuery = $state('');

	async function openEditor(r: AccessRule | null) {
		edit = r;
		fName = r?.name ?? '';
		fDescription = r?.description ?? '';
		fGroups = r ? [...r.groups] : [];
		fAll = r?.all_hosts ?? true;
		fHosts = r ? [...r.hosts] : [];
		fNoPassword = r?.no_password ?? false;
		fEnabled = r?.enabled ?? true;
		fError = '';
		gQuery = '';
		open = true;
		if (groups.length === 0) {
			try {
				const g = await api<{ groups: DirGroup[] | null }>('GET', '/groups');
				groups = (g.groups ?? []).filter((x) => x.type === 'security').sort((a, b) => a.name.localeCompare(b.name, 'fr'));
			} catch (err) {
				fError = dirErrorText(err);
			}
		}
	}
	const shownGroups = $derived.by(() => {
		const q = gQuery.trim().toLowerCase();
		return q ? groups.filter((g) => g.name.toLowerCase().includes(q) || fGroups.includes(g.name)) : groups;
	});

	async function save(e: SubmitEvent) {
		e.preventDefault();
		fError = '';
		const body = {
			name: fName.trim(),
			description: fDescription.trim(),
			groups: fGroups,
			all_hosts: fAll,
			hosts: fAll ? [] : fHosts,
			no_password: sudo && fNoPassword,
			enabled: fEnabled
		};
		try {
			if (edit) await api('PUT', `/policies/${kind}/${edit.id}`, body);
			else await api('POST', `/policies/${kind}`, body);
			toast(`Règle « ${body.name} » enregistrée`);
			open = false;
			await load();
		} catch (err) {
			fError = dirErrorText(err);
		}
	}
	async function toggle(r: AccessRule) {
		try {
			await api('PUT', `/policies/${kind}/${r.id}`, { ...r, enabled: !r.enabled });
			toast(`Règle « ${r.name} » ${r.enabled ? 'désactivée' : 'activée'}`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function remove(r: AccessRule) {
		const what = sudo ? 'ses membres perdront sudo' : 'ses membres ne pourront plus se connecter';
		if (!window.confirm(`Supprimer la règle « ${r.name} » ? Sur les ordinateurs concernés, ${what} (sauf autre règle).`)) return;
		try {
			await api('DELETE', `/policies/${kind}/${r.id}`);
			toast(`Règle « ${r.name} » supprimée`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
</script>

<div class="page-head">
	<div>
		<div class="muted small">Politiques / {sudo ? 'Règles sudo' : 'Règles d’accès (HBAC)'}</div>
		<h1>{sudo ? 'Règles sudo' : 'Règles d’accès (HBAC)'}</h1>
		{#if sudo}
			<p>
				Groupes de l’annuaire autorisés à lancer toute commande en root avec <code>sudo</code> sur les <a href="/devices">serveurs Linux</a>,
				avec leur mot de passe ou sans. Les membres doivent aussi pouvoir se connecter au serveur (<a href="/hbac">règles d’accès</a>).
				Les règles « Tous les ordinateurs » s’appliquent aussi aux <a href="/controllers">contrôleurs de domaine</a>, où seuls les membres de
				Domain Admins ouvrent une session (comptes <code>DOMAINE\identifiant</code>). Sur les ordinateurs Windows, ces groupes entrent dans le
				groupe local Administrateurs (« Sans mot de passe » n’y change rien).
			</p>
		{:else}
			<p>
				Groupes de l’annuaire autorisés à ouvrir une session (SSH, console) sur les <a href="/devices">ordinateurs</a>. Un ordinateur auquel
				aucune règle ne s’applique n’accepte aucun compte du domaine ; les comptes locaux (root, administrateur local) ne sont pas concernés.
				Sous Windows, les administrateurs gardent toujours l’accès et les groupes autorisés peuvent aussi se connecter par le Bureau à distance
				(s’il est activé).
			</p>
		{/if}
	</div>
	{#if canWrite}<button type="button" class="btnp" onclick={() => openEditor(null)}>+ Nouvelle règle</button>{/if}
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

{#if rules}
	<section class="card">
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 720px">
				<thead>
					<tr>
						<th>Règle</th>
						<th>Groupes</th>
						<th>Serveurs</th>
						{#if sudo}<th>Mot de passe</th>{/if}
						<th>État</th>
						{#if canWrite}<th></th>{/if}
					</tr>
				</thead>
				<tbody>
					{#each rules as r (r.id)}
						<tr class:off={!r.enabled}>
							<td><b>{r.name}</b>{#if r.description}<div class="muted small">{r.description}</div>{/if}</td>
							<td>{r.groups.join(', ')}</td>
							<td class="small">{hostsText(r)}</td>
							{#if sudo}<td>{#if r.no_password}<span class="chip warn">sans mot de passe</span>{:else}<span class="muted small">demandé</span>{/if}</td>{/if}
							<td>{#if r.enabled}<span class="chip ok">active</span>{:else}<span class="chip">désactivée</span>{/if}</td>
							{#if canWrite}
								<td style="text-align: right; white-space: nowrap">
									<button type="button" class="lnk" onclick={() => openEditor(r)}>Modifier</button> ·
									<button type="button" class="lnk" onclick={() => toggle(r)}>{r.enabled ? 'Désactiver' : 'Activer'}</button> ·
									<button type="button" class="lnk bad-t" onclick={() => remove(r)}>Supprimer</button>
								</td>
							{/if}
						</tr>
					{:else}
						<tr><td colspan="6" class="muted small">{sudo ? 'Aucune règle : personne ne peut utiliser sudo avec un compte du domaine.' : 'Aucune règle : aucun compte du domaine ne peut se connecter aux ordinateurs.'}</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/if}

{#if open}
	<Modal title={edit ? `Modifier « ${edit.name} »` : sudo ? 'Nouvelle règle sudo' : 'Nouvelle règle d’accès'} onclose={() => (open = false)}>
		<form class="stack" onsubmit={save}>
			<label class="field">Nom<input class="inp" bind:value={fName} maxlength="64" placeholder={sudo ? 'Administrateurs système' : 'Équipe web sur les serveurs web'} required /></label>
			<label class="field">Description<input class="inp" bind:value={fDescription} maxlength="256" /></label>
			<fieldset class="box">
				<legend>Groupes</legend>
				<input class="inp" type="search" placeholder="Rechercher un groupe…" aria-label="Rechercher un groupe" bind:value={gQuery} />
				<div class="list">
					{#each shownGroups as g (g.id)}
						<label class="row"><input type="checkbox" value={g.name} bind:group={fGroups} /> {g.name}{#if g.description}<span class="muted small"> — {g.description}</span>{/if}</label>
					{:else}
						<span class="muted small">Aucun groupe de sécurité.</span>
					{/each}
				</div>
			</fieldset>
			<fieldset class="box">
				<legend>Ordinateurs</legend>
				<label class="row"><input type="radio" name="hosts" value={true} bind:group={fAll} /> Tous les ordinateurs, y compris ceux inscrits plus tard{sudo ? ' et les contrôleurs de domaine' : ''}</label>
				<label class="row"><input type="radio" name="hosts" value={false} bind:group={fAll} /> Ordinateurs choisis</label>
				{#if !fAll}
					<div class="list">
						{#each devices as d (d.id)}
							<label class="row"><input type="checkbox" value={d.id} bind:group={fHosts} /> <span class="mono">{d.dns_host_name || d.name}</span></label>
						{:else}
							<span class="muted small">Aucun ordinateur inscrit.</span>
						{/each}
					</div>
				{/if}
			</fieldset>
			{#if sudo}
				<label class="row"><input type="checkbox" bind:checked={fNoPassword} /> Sans mot de passe (NOPASSWD)</label>
				{#if fNoPassword}
					<div class="alert warn small">
						Les membres deviennent root sans retaper leur mot de passe : une session SSH ouverte (clé volée, poste laissé ouvert) suffit. Réservez
						cette option à des groupes restreints.
					</div>
				{/if}
			{/if}
			<label class="row"><input type="checkbox" bind:checked={fEnabled} /> Règle active</label>
			{#if fError}<div class="alert error">{fError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (open = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!fName.trim() || fGroups.length === 0 || (!fAll && fHosts.length === 0)}>Enregistrer</button>
			</div>
		</form>
	</Modal>
{/if}

<style>
	.box { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin: 0; display: grid; gap: 6px; font-size: 13px; }
	.box legend { padding: 0 4px; font-weight: 500; }
	.list { max-height: 220px; overflow-y: auto; display: grid; gap: 4px; }
	.off td { opacity: 0.6; }
	.bad-t { color: var(--danger); }
</style>
