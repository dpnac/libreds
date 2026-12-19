<script lang="ts">
	import { onMount } from 'svelte';
	import { api, type AppPassword, type AuthClient } from '#lib/api.ts';
	import { appUsageLabel, appUsages, relative } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import Modal from '#lib/components/Modal.svelte';

	let passwords = $state<AppPassword[] | null>(null);
	let clients = $state<AuthClient[] | null>(null);
	let error = $state('');
	let query = $state('');

	const canRevoke = $derived(can('users.password'));
	const canClients = $derived(can('system.read'));
	const canWrite = $derived(can('settings.write'));

	async function load() {
		error = '';
		try {
			const [p, c] = await Promise.all([
				api<{ app_passwords: AppPassword[] | null }>('GET', '/app-passwords'),
				canClients ? api<{ auth_clients: AuthClient[] | null }>('GET', '/auth-clients') : Promise.resolve(null)
			]);
			passwords = p.app_passwords ?? [];
			clients = c ? (c.auth_clients ?? []) : null;
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	onMount(load);

	const shown = $derived.by(() => {
		const q = query.trim().toLowerCase();
		const all = passwords ?? [];
		return q ? all.filter((p) => p.user_login.toLowerCase().includes(q) || p.name.toLowerCase().includes(q)) : all;
	});
	const day = (iso: string) => new Date(iso).toLocaleDateString('fr-FR');
	function expiry(p: AppPassword): [string, string] {
		if (!p.expires_at) return ['jamais', ''];
		const left = (new Date(p.expires_at).getTime() - Date.now()) / 86400000;
		if (left <= 0) return [`expiré le ${day(p.expires_at)}`, 'bad'];
		return [day(p.expires_at), left <= 14 ? 'warn' : ''];
	}
	const lastUse = (at?: string, ip?: string, svc?: string) =>
		at ? `${relative(at)}${svc || ip ? ` · ${[svc ? appUsageLabel(svc) : '', ip ?? ''].filter(Boolean).join(', ')}` : ''}` : 'jamais';

	async function revoke(p: AppPassword) {
		if (!window.confirm(`Révoquer « ${p.name} » de ${p.user_login} ? Les appareils et agents qui l’utilisent ne pourront plus se connecter.`)) return;
		try {
			await api('DELETE', `/users/${p.user_id}/app-passwords/${p.id}`);
			toast(`« ${p.name} » révoqué`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}

	// ------------------------------------------------------- auth clients
	let cOpen = $state(false);
	let cEdit = $state<AuthClient | null>(null);
	let cName = $state('');
	let cUsages = $state<string[]>(['imap', 'smtp']);
	let cDirectory = $state(false);
	let cError = $state('');
	let token = $state<{ name: string; token: string } | null>(null);
	let copied = $state('');

	function openClient(c: AuthClient | null) {
		cEdit = c;
		cName = c?.name ?? '';
		cUsages = c ? [...c.usages] : ['imap', 'smtp'];
		cDirectory = c?.directory_password ?? false;
		cError = '';
		cOpen = true;
	}
	async function saveClient(e: SubmitEvent) {
		e.preventDefault();
		cError = '';
		const body = { name: cName.trim(), usages: cUsages, directory_password: cDirectory };
		try {
			if (cEdit) {
				await api('PATCH', `/auth-clients/${cEdit.id}`, body);
				toast(`${body.name} enregistré`);
			} else {
				const r = await api<{ auth_client: AuthClient; token: string }>('POST', '/auth-clients', body);
				token = { name: r.auth_client.name, token: r.token };
				copied = '';
			}
			cOpen = false;
			await load();
		} catch (err) {
			cError = dirErrorText(err);
		}
	}
	async function rotate(c: AuthClient) {
		if (!window.confirm(`Émettre un nouveau jeton pour ${c.name} ? L’ancien cesse aussitôt de fonctionner : remplacez-le sur le serveur.`)) return;
		try {
			const r = await api<{ token: string }>('POST', `/auth-clients/${c.id}/token`);
			token = { name: c.name, token: r.token };
			copied = '';
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function removeClient(c: AuthClient) {
		if (!window.confirm(`Supprimer ${c.name} ? Ce serveur ne pourra plus vérifier de connexion.`)) return;
		try {
			await api('DELETE', `/auth-clients/${c.id}`);
			toast(`${c.name} supprimé`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function copy(what: string, text: string) {
		await navigator.clipboard.writeText(text);
		copied = what;
	}
	const confSnippet = $derived(
		`# /etc/libreds/auth-check.conf\nurl = ${typeof location === 'undefined' ? 'https://console' : location.origin}\ntoken_file = /etc/libreds/auth-check.token\n# nom des comptes pour Dovecot : mail, login ou upn\nusername = mail`
	);
</script>

<svelte:head><title>Mots de passe d’application — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Authentification / Mots de passe d’application</div>
		<h1>Mots de passe d’application</h1>
		<p>
			Secrets à usage limité (IMAP, SMTP, POP3, CalDAV/CardDAV) pour les clients de messagerie et les agents, à la place du mot de passe de
			l’annuaire. On les crée depuis la fiche de chaque utilisateur.
		</p>
	</div>
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

{#if passwords}
	<section class="card">
		<div class="row" style="justify-content: space-between; padding: 14px 20px">
			<h2>{passwords.length} mot{passwords.length > 1 ? 's' : ''} de passe d’application</h2>
			<input class="inp search" type="search" placeholder="Utilisateur ou nom…" aria-label="Rechercher" bind:value={query} />
		</div>
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 760px">
				<thead>
					<tr>
						<th>Utilisateur</th>
						<th>Nom</th>
						<th>Usages</th>
						<th>Réseaux</th>
						<th>Dernière utilisation</th>
						<th>Expiration</th>
						{#if canRevoke}<th></th>{/if}
					</tr>
				</thead>
				<tbody>
					{#each shown as p (p.id)}
						{@const [exp, cls] = expiry(p)}
						<tr>
							<td class="mono">{p.user_login}</td>
							<td>{p.name}</td>
							<td>{p.usages.map(appUsageLabel).join(' · ')}</td>
							<td class="mono small">{p.allowed_networks?.length ? p.allowed_networks.join(', ') : 'tous'}</td>
							<td class="small">{lastUse(p.last_used_at, p.last_used_ip, p.last_used_service)}</td>
							<td class="small"><span class:warn-t={cls === 'warn'} class:bad-t={cls === 'bad'}>{exp}</span></td>
							{#if canRevoke}<td style="text-align: right"><button type="button" class="lnk bad-t" onclick={() => revoke(p)}>Révoquer</button></td>{/if}
						</tr>
					{:else}
						<tr><td colspan="7" class="muted small">{query ? 'Aucun résultat.' : 'Aucun mot de passe d’application.'}</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/if}

{#if clients}
	<section class="card pad" style="margin-top: 16px">
		<div class="row" style="justify-content: space-between">
			<h2>Clients d’authentification</h2>
			{#if canWrite}<button type="button" class="btn sm" onclick={() => openClient(null)}>+ Client</button>{/if}
		</div>
		<p class="muted small" style="margin-top: 6px">
			Un client est un <b>serveur</b> (Dovecot, Postfix…) qui demande à LibreDS, par <span class="mono">libreds auth-check</span> et un jeton
			<span class="mono">lds_svc_…</span>, si le mot de passe saisi par un utilisateur est bon. Ce n’est pas un compte de l’annuaire : il n’a ni
			identifiant ni mot de passe AD, et ne sert pas à un navigateur LDAP. La colonne « Mot de passe de l’annuaire » dit ce que le client accepte
			des utilisateurs : <i>refusé</i> = seulement leurs mots de passe d’application (<span class="mono">lds_app_…</span>, jamais envoyés à l’annuaire,
			donc sans risque de verrouiller le compte AD) ; <i>accepté</i> = aussi leur mot de passe AD.
		</p>
		<div style="overflow-x: auto; margin-top: 10px">
			<table class="t" style="min-width: 620px">
				<thead>
					<tr>
						<th>Nom</th>
						<th>Usages</th>
						<th>Mot de passe AD des utilisateurs</th>
						<th>Dernière utilisation</th>
						{#if canWrite}<th></th>{/if}
					</tr>
				</thead>
				<tbody>
					{#each clients as c (c.id)}
						<tr>
							<td><b>{c.name}</b></td>
							<td>{c.usages.map(appUsageLabel).join(' · ')}</td>
							<td>{#if c.directory_password}<span class="chip warn">accepté</span>{:else}<span class="muted">refusé (mots de passe d’application seulement)</span>{/if}</td>
							<td class="small">{lastUse(c.last_used_at, c.last_used_ip)}</td>
							{#if canWrite}
								<td style="text-align: right; white-space: nowrap">
									<button type="button" class="lnk" onclick={() => openClient(c)}>Modifier</button> ·
									<button type="button" class="lnk" onclick={() => rotate(c)}>Nouveau jeton</button> ·
									<button type="button" class="lnk bad-t" onclick={() => removeClient(c)}>Supprimer</button>
								</td>
							{/if}
						</tr>
					{:else}
						<tr><td colspan="5" class="muted small">Aucun client : aucun serveur ne peut encore vérifier de mot de passe d’application.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/if}

{#if cOpen}
	<Modal title={cEdit ? `Modifier ${cEdit.name}` : 'Nouveau client d’authentification'} onclose={() => (cOpen = false)}>
		<form class="stack" onsubmit={saveClient}>
			<label class="field">Nom<input class="inp" bind:value={cName} maxlength="64" placeholder="Serveur de messagerie" autocomplete="off" required /></label>
			<fieldset class="usages">
				<legend>Usages vérifiés</legend>
				{#each appUsages as x (x.key)}
					<label class="row"><input type="checkbox" value={x.key} bind:group={cUsages} /> {x.label} <span class="muted small">{x.help}</span></label>
				{/each}
			</fieldset>
			<label class="row"><input type="checkbox" bind:checked={cDirectory} /> Accepter aussi le mot de passe de l’annuaire</label>
			{#if cDirectory}
				<div class="alert warn small">
					Les mots de passe sans préfixe <span class="mono">lds_app_</span> seront vérifiés par Samba : des erreurs répétées peuvent verrouiller
					le compte AD, et ces connexions échappent à la double authentification.
				</div>
			{/if}
			{#if cError}<div class="alert error">{cError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (cOpen = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!cName.trim() || cUsages.length === 0}>{cEdit ? 'Enregistrer' : 'Créer'}</button>
			</div>
		</form>
	</Modal>
{/if}

{#if token}
	<Modal title="Jeton de {token.name}" onclose={() => ((token = null), (copied = ''))}>
		<div class="stack">
			<p style="margin: 0">
				À enregistrer sur le serveur de messagerie dans <span class="mono">/etc/libreds/auth-check.token</span> (lisible par root et Dovecot
				seulement). Il ne sera plus affiché :
			</p>
			<code class="otp secret">{token.token}</code>
			<div class="row"><button type="button" class="btn" onclick={() => copy('token', token!.token)}>{copied === 'token' ? 'Copié' : 'Copier le jeton'}</button></div>
			<p class="small" style="margin: 0">Configuration de <span class="mono">libreds auth-check</span> :</p>
			<pre class="snippet">{confSnippet}</pre>
			<div class="row"><button type="button" class="btn sm" onclick={() => copy('conf', confSnippet)}>{copied === 'conf' ? 'Copié' : 'Copier la configuration'}</button></div>
			<p class="muted small" style="margin: 0">
				Ajoutez <span class="mono">ca_file</span> avec la CA interne si cette adresse n’a pas de certificat public. Branchement Dovecot et Postfix :
				<span class="mono">docs/messagerie.md</span>.
			</p>
		</div>
	</Modal>
{/if}

<style>
	.search { max-width: 280px; }
	.secret { overflow-wrap: anywhere; word-break: break-all; }
	.snippet { margin: 0; padding: 10px 12px; border-radius: 8px; background: var(--bg); font-size: 12px; overflow-x: auto; }
	.usages { border: 0; padding: 0; margin: 0; display: grid; gap: 4px; font-size: 13px; }
	.usages legend { padding: 0; margin-bottom: 4px; font-weight: 500; }
	.warn-t { color: var(--warn); }
	.bad-t { color: var(--danger); }
</style>
