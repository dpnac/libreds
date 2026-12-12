<script lang="ts">
	import { api, type Account, type Role } from '#lib/api.ts';
	import { errorMessage, formatDate, relative } from '#lib/i18n.ts';
	import { auth, can } from '#lib/session.svelte.ts';
	import { initials } from '#lib/format.ts';
	import Modal from '#lib/components/Modal.svelte';

	let admins = $state<Account[]>([]);
	let roles = $state<Role[]>([]);
	let error = $state('');
	let selected = $state<Account | null>(null);
	let creating = $state(false);
	// One-time password shown once after creation or reset.
	let secret = $state<{ username: string; password: string } | null>(null);

	const roleName = (id: string) => roles.find((r) => r.id === id)?.name ?? id;
	const me = $derived(auth.session!.account.id);

	async function load() {
		try {
			const [a, r] = await Promise.all([
				api<{ admins: Account[] }>('GET', '/admins'),
				can('roles.read') ? api<{ roles: Role[] }>('GET', '/roles') : Promise.resolve({ roles: [] })
			]);
			admins = a.admins;
			roles = r.roles;
			if (selected) selected = admins.find((x) => x.id === selected!.id) ?? null;
		} catch (e) {
			error = errorMessage(e);
		}
	}

	$effect(() => {
		load();
	});

	function status(a: Account): [string, string] {
		if (a.disabled) return ['Désactivé', ''];
		if (a.locked_until && new Date(a.locked_until) > new Date()) return ['Verrouillé', 'warn'];
		return ['Actif', 'ok'];
	}

	// --- creation ---
	let nUser = $state('');
	let nName = $state('');
	let nEmail = $state('');
	let nRoles = $state<string[]>([]);
	let createError = $state('');

	function openCreate() {
		nUser = nName = nEmail = createError = '';
		nRoles = [];
		creating = true;
	}

	async function create(e: SubmitEvent) {
		e.preventDefault();
		createError = '';
		try {
			const r = await api<{ account: Account; initial_password: string }>('POST', '/admins', {
				username: nUser,
				display_name: nName,
				email: nEmail,
				roles: nRoles
			});
			creating = false;
			secret = { username: r.account.username, password: r.initial_password };
			await load();
		} catch (err) {
			createError = errorMessage(err);
		}
	}

	// --- actions on the selected account ---
	let actionError = $state('');
	let editRoles = $state<string[]>([]);

	function select(a: Account) {
		selected = a;
		editRoles = [...a.roles];
		actionError = '';
	}

	async function act(fn: () => Promise<unknown>) {
		actionError = '';
		try {
			await fn();
			await load();
			if (selected) editRoles = [...selected.roles];
		} catch (err) {
			actionError = errorMessage(err);
		}
	}

	const saveRoles = () => act(() => api('PUT', `/admins/${selected!.id}/roles`, { roles: editRoles }));
	const toggleDisabled = () => act(() => api('PATCH', `/admins/${selected!.id}`, { disabled: !selected!.disabled }));
	const resetMfa = () =>
		window.confirm('Supprimer l’application d’authentification de ce compte ? Il devra en configurer une nouvelle.') &&
		act(() => api('POST', `/admins/${selected!.id}/reset-mfa`));
	const resetPassword = () =>
		window.confirm('Générer un mot de passe provisoire ? Le compte sera déconnecté.') &&
		act(async () => {
			const r = await api<{ initial_password: string }>('POST', `/admins/${selected!.id}/reset-password`);
			secret = { username: selected!.username, password: r.initial_password };
		});

	let copied = $state(false);
	async function copySecret() {
		await navigator.clipboard.writeText(secret!.password);
		copied = true;
	}
</script>

<svelte:head><title>Rôles d’administration — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Rôles d’administration</h1>
		<p>Comptes administrateurs de la console et rôles délégués.</p>
	</div>
	{#if can('admins.write')}<button type="button" class="btnp" onclick={openCreate}>+ Nouvel administrateur</button>{/if}
</div>

{#if error}<div class="alert error">{error}</div>{/if}

<div class="row" style="gap: 24px; align-items: flex-start">
	<section class="card" style="flex: 3 1 520px; min-width: 0; overflow-x: auto">
		<table class="t">
			<thead><tr><th>Administrateur</th><th>Rôles</th><th>MFA</th><th>Statut</th><th class="hide-m">Connexion</th></tr></thead>
			<tbody>
				{#each admins as a (a.id)}
					{@const [label, cls] = status(a)}
					<tr class="clickable" class:sel={selected?.id === a.id} onclick={() => select(a)}>
						<td>
							<div class="row" style="flex-wrap: nowrap; gap: 10px">
								<span class="avatar">{initials(a)}</span>
								<div><b>{a.display_name || a.username}</b><div class="muted small mono">{a.username}</div></div>
							</div>
						</td>
						<td><div class="row" style="gap: 4px">{#each a.roles as r (r)}<span class="chip accent">{roleName(r)}</span>{:else}<span class="muted">—</span>{/each}</div></td>
						<td>{#if a.totp_enabled}<span class="chip ok">TOTP</span>{:else}<span class="chip warn">À configurer</span>{/if}</td>
						<td><span class="chip {cls}">{label}</span></td>
						<td class="hide-m muted">{relative(a.last_login_at)}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</section>

	{#if selected}
		<section class="card pad stack" style="flex: 2 1 300px">
			<div class="row" style="justify-content: space-between">
				<h2>{selected.display_name || selected.username}</h2>
				<button type="button" class="lnk" onclick={() => (selected = null)}>Fermer</button>
			</div>
			<div class="muted small">
				<span class="mono">{selected.username}</span>{#if selected.email} · {selected.email}{/if}<br />
				Créé le {formatDate(selected.created_at)} · dernière connexion {relative(selected.last_login_at)}
			</div>
			{#if can('roles.assign') && roles.length}
				<fieldset class="stack" style="border: 0; padding: 0; margin: 0; gap: 6px">
					<legend class="small" style="font-weight: 600; margin-bottom: 6px">Rôles</legend>
					{#each roles as r (r.id)}
						<label class="row small" style="flex-wrap: nowrap; align-items: flex-start"
							><input type="checkbox" value={r.id} bind:group={editRoles} />
							<span><b>{r.name}</b><br /><span class="muted">{r.description}</span></span></label
						>
					{/each}
					<div><button type="button" class="btn sm" onclick={saveRoles}>Enregistrer les rôles</button></div>
				</fieldset>
			{/if}
			{#if can('admins.write') && selected.id !== me}
				<div class="row">
					<button type="button" class="btn sm" onclick={resetPassword}>Mot de passe provisoire</button>
					<button type="button" class="btn sm" onclick={resetMfa} disabled={!selected.totp_enabled}>Réinitialiser la MFA</button>
					<button type="button" class="btn sm" class:danger={!selected.disabled} onclick={toggleDisabled}
						>{selected.disabled ? 'Réactiver' : 'Désactiver'}</button
					>
				</div>
			{/if}
			{#if actionError}<div class="alert error">{actionError}</div>{/if}
		</section>
	{/if}
</div>

{#if roles.length}
	<h2 style="margin-top: 8px">Rôles</h2>
	<div class="roles">
		{#each roles as r (r.id)}
			<div class="card pad stack" style="gap: 8px">
				<div class="row" style="justify-content: space-between">
					<b>{r.name}</b>{#if r.builtin}<span class="chip">Intégré</span>{/if}
				</div>
				<span class="muted small">{r.description}</span>
				<div class="row" style="gap: 4px">
					{#each r.permissions as p (p)}<span class="chip mono" style="font-size: 11px">{p === '*' ? 'tous les droits' : p}</span>{/each}
				</div>
				<span class="muted small">{admins.filter((a) => a.roles.includes(r.id)).length} membre(s)</span>
			</div>
		{/each}
	</div>
{/if}

{#if creating}
	<Modal title="Nouvel administrateur" onclose={() => (creating = false)}>
		<form class="stack" onsubmit={create}>
			<label class="field">Identifiant<input class="inp" bind:value={nUser} required autocomplete="off" /></label>
			<label class="field">Nom affiché<input class="inp" bind:value={nName} /></label>
			<label class="field">E-mail<input class="inp" type="email" bind:value={nEmail} /></label>
			{#if can('roles.assign')}
				<fieldset class="stack" style="border: 0; padding: 0; margin: 0; gap: 4px">
					<legend class="small" style="font-weight: 600; margin-bottom: 4px">Rôles</legend>
					{#each roles as r (r.id)}<label class="row small"><input type="checkbox" value={r.id} bind:group={nRoles} /> {r.name}</label>{/each}
				</fieldset>
			{/if}
			<p class="muted small" style="margin: 0">
				Un mot de passe provisoire sera affiché une seule fois. À la première connexion, l’administrateur configurera sa double
				authentification puis choisira son mot de passe.
			</p>
			{#if createError}<div class="alert error">{createError}</div>{/if}
			<div class="row" style="justify-content: flex-end"><button type="submit" class="btnp">Créer</button></div>
		</form>
	</Modal>
{/if}

{#if secret}
	<Modal title="Mot de passe provisoire" onclose={() => ((secret = null), (copied = false))}>
		<div class="stack">
			<p style="margin: 0">Transmettez ce mot de passe à <b>{secret.username}</b> par un canal sûr. Il ne sera plus affiché.</p>
			<code class="otp">{secret.password}</code>
			<div class="row"><button type="button" class="btn" onclick={copySecret}>{copied ? 'Copié' : 'Copier'}</button></div>
		</div>
	</Modal>
{/if}

<style>
	.roles { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 16px; }
	.otp { font-size: 18px; background: #f9fafb; border: 1px solid var(--line); border-radius: 8px; padding: 12px; text-align: center; letter-spacing: .05em; }
</style>
