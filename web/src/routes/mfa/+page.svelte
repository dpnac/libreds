<script lang="ts">
	import { api, type MFAOverview, type UserMFA } from '#lib/api.ts';
	import { errorMessage, formatDate, relative, smartcardKinds } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';

	let data = $state<MFAOverview | null>(null);
	let error = $state('');
	let q = $state('');
	let filter = $state<'all' | 'none' | 'strong' | 'service' | 'disabled'>('all');

	async function load() {
		error = '';
		try {
			data = await api<MFAOverview>('GET', '/mfa/overview');
		} catch (e) {
			error = errorMessage(e);
		}
	}
	load();

	// A second factor: an authenticator app, a PIV card or a token (a .p12
	// file is one factor only, like a password).
	const strong = (u: UserMFA) => u.totp || (u.passkeys ?? 0) > 0 || (u.cards.piv ?? 0) > 0 || (u.cards.token ?? 0) > 0;
	// Accounts that sign in to the single sign-on: enabled, not service accounts.
	const counted = (u: UserMFA) => u.enabled && !u.service;
	const locked = (iso?: string) => !!iso && new Date(iso).getTime() > Date.now();
	// Lockouts last a day at most: the time alone when it is today.
	const until = (iso?: string) => {
		if (!iso) return '';
		const d = new Date(iso);
		const time = d.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
		return d.toDateString() === new Date().toDateString() ? time : d.toLocaleDateString('fr-FR') + ' ' + time;
	};

	const users = $derived(data?.users ?? []);
	const stats = $derived({
		strong: users.filter((u) => counted(u) && strong(u)).length,
		none: users.filter((u) => counted(u) && !strong(u)).length,
		service: users.filter((u) => u.service).length,
		disabled: users.filter((u) => !u.enabled).length,
		fewCodes: users.filter((u) => counted(u) && u.totp && !u.console && u.recovery_codes <= 2).length,
		adminsNone: (data?.admins ?? []).filter((a) => !a.disabled && !a.totp).length
	});
	const shown = $derived(
		users
			.filter((u) => {
				switch (filter) {
					case 'none':
						return counted(u) && !strong(u);
					case 'strong':
						return counted(u) && strong(u);
					case 'service':
						return u.service;
					case 'disabled':
						return !u.enabled;
					default:
						return true;
				}
			})
			.filter((u) => {
				const s = q.trim().toLowerCase();
				return !s || u.login.toLowerCase().includes(s) || u.display_name.toLowerCase().includes(s);
			})
			// Accounts without a second factor first.
			.sort((a, b) => Number(counted(b) && !strong(b)) - Number(counted(a) && !strong(a)) || a.login.localeCompare(b.login))
	);
	const pills = $derived<[typeof filter, string][]>([
		['all', `Tous · ${users.length}`],
		['none', `Sans MFA · ${stats.none}`],
		['strong', `Avec MFA · ${stats.strong}`],
		['service', `Comptes de service · ${stats.service}`],
		['disabled', `Désactivés · ${stats.disabled}`]
	]);

	function cards(u: UserMFA): [string, number][] {
		return Object.entries(u.cards).filter(([, n]) => n > 0);
	}

	async function reset(u: UserMFA) {
		if (!window.confirm(`Réinitialiser la double authentification de ${u.login} ? Il devra configurer une nouvelle application à sa prochaine connexion.`)) return;
		try {
			await api('DELETE', `/users/${u.id}/sso/mfa`);
			toast(`Double authentification de ${u.login} réinitialisée`);
			await load();
		} catch (e) {
			error = errorMessage(e);
		}
	}
</script>

<svelte:head><title>MFA & jetons — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>MFA & jetons</h1>
		<p>Second facteur de chaque compte : application d’authentification (TOTP), codes de secours, cartes à puce et tokens. Les comptes sans second facteur sont en tête.</p>
	</div>
</div>

{#if error}<div class="alert error">{error}</div>{/if}

{#if data}
	<div class="grid-kpi" style="margin-bottom: 20px">
		<div class="card pad kpi">
			<div class="muted small">Utilisateurs avec MFA</div>
			<div class="num">{stats.strong}</div>
		</div>
		<div class="card pad kpi">
			<div class="muted small">Utilisateurs sans MFA</div>
			<div class="num" class:bad={stats.none > 0}>{stats.none}</div>
		</div>
		<div class="card pad kpi">
			<div class="muted small">Deux codes de secours ou moins</div>
			<div class="num" class:warn={stats.fewCodes > 0}>{stats.fewCodes}</div>
		</div>
		{#if data.admins}
			<div class="card pad kpi">
				<div class="muted small">Administrateurs sans TOTP</div>
				<div class="num" class:bad={stats.adminsNone > 0}>{stats.adminsNone}</div>
			</div>
		{/if}
	</div>

	<section class="card pad stack" style="margin-bottom: 20px">
		<h2>Politique</h2>
		<dl class="kv small">
			<dt>SSO</dt>
			<dd>
				{#if !data.sso_enabled}
					Désactivé
				{:else if data.require_mfa}
					<span class="chip ok">Double authentification exigée</span> : un utilisateur sans second facteur en configure un à sa prochaine connexion.
				{:else}
					<span class="chip warn">Double authentification facultative</span> : chacun choisit d’en configurer une depuis Mon espace.
				{/if}
				{#if can('sso.read')}<a href="/sso" class="lnk">Réglages du SSO</a>{/if}
			</dd>
			<dt>Console</dt>
			<dd>{data.console_require_totp ? 'Application TOTP exigée pour chaque administrateur.' : 'Application TOTP facultative pour les administrateurs.'}</dd>
			<dt>Comptes de service</dt>
			<dd>Jamais de double authentification : ils ne se connectent pas au SSO (mots de passe d’application, jetons).</dd>
			<dt>Fichier .p12</dt>
			<dd>Compte comme un seul facteur : une connexion avec un fichier demande aussi le code TOTP.</dd>
		</dl>
	</section>

	{#if data.sso_enabled || users.length > 0}
		<div class="row tools">
			<div class="pills" role="tablist" aria-label="Filtre">
				{#each pills as [k, label] (k)}
					<button type="button" role="tab" aria-selected={filter === k} class="pill" class:on={filter === k} onclick={() => (filter = k)}>{label}</button>
				{/each}
			</div>
			<input class="inp search" placeholder="Rechercher un utilisateur…" bind:value={q} aria-label="Rechercher" />
		</div>

		<section class="card" style="overflow-x: auto; margin-bottom: 24px">
			<table class="t">
				<thead>
					<tr><th>Utilisateur</th><th>Second facteur</th><th class="hide-m">Codes de secours</th><th class="hide-m">Dernière connexion SSO</th><th class="hide-m"></th></tr>
				</thead>
				<tbody>
					{#each shown as u (u.id)}
						<tr>
							<td>
								<b>{u.login}</b>
								{#if u.display_name && u.display_name !== u.login}<div class="muted small">{u.display_name}</div>{/if}
								{#if u.totp && !u.console && can('users.mfa')}
									<button type="button" class="btn sm only-m" style="margin-top: 6px" onclick={() => reset(u)}>Réinitialiser</button>
								{/if}
							</td>
							<td>
								<div class="chips">
									{#if u.service}
										<span class="chip">Compte de service</span>
									{:else if !u.enabled}
										<span class="chip">Désactivé</span>
									{/if}
									{#if u.totp}
										<span class="chip ok" title={u.enabled_at ? 'Depuis le ' + formatDate(u.enabled_at) : ''}>TOTP{u.console ? ' (console)' : ''}</span>
									{/if}
									{#if u.passkeys}<span class="chip ok">{u.passkeys > 1 ? u.passkeys + ' × ' : ''}passkey</span>{/if}
									{#each cards(u) as [kind, n] (kind)}
										<span class="chip" class:ok={kind !== 'file'}>{n > 1 ? n + ' × ' : ''}{kind === 'file' ? 'fichier .p12' : kind === 'piv' ? 'carte PIV' : smartcardKinds[kind] ?? kind}</span>
									{/each}
									{#if counted(u) && !strong(u)}<span class="chip bad">Aucun</span>{/if}
									{#if locked(u.locked_until)}<span class="chip warn" title="Trop de codes incorrects">Verrouillé jusqu’à {until(u.locked_until)}</span>{/if}
								</div>
							</td>
							<td class="hide-m">
								{#if u.totp}
									{#if u.console}<span class="muted small">gérés dans la console</span>
									{:else}<span class:warn-text={u.recovery_codes <= 2}>{u.recovery_codes}</span>{/if}
								{:else}—{/if}
							</td>
							<td class="hide-m small">{u.last_sign_in_at ? relative(u.last_sign_in_at) : 'jamais'}</td>
							<td class="hide-m" style="text-align: right; white-space: nowrap">
								{#if u.totp && !u.console && can('users.mfa')}
									<button type="button" class="btn sm" onclick={() => reset(u)}>Réinitialiser</button>
								{/if}
							</td>
						</tr>
					{:else}
						<tr><td colspan="5" class="muted">Aucun utilisateur pour ce filtre.</td></tr>
					{/each}
				</tbody>
			</table>
		</section>
	{/if}

	{#if data.admins}
		<h2 style="margin: 8px 0 12px">Comptes de la console</h2>
		<section class="card" style="overflow-x: auto">
			<table class="t">
				<thead><tr><th>Compte</th><th>Second facteur</th><th class="hide-m">Codes de secours</th><th class="hide-m">Dernière connexion</th></tr></thead>
				<tbody>
					{#each data.admins as a (a.id)}
						<tr>
							<td>
								<b>{a.username}</b>
								{#if a.display_name}<div class="muted small">{a.display_name}</div>{/if}
							</td>
							<td>
								<div class="chips">
									{#if a.disabled}<span class="chip">Désactivé</span>{/if}
									{#if a.totp}<span class="chip ok">TOTP</span>{:else if !a.disabled}<span class="chip bad">Aucun</span>{/if}
									{#if a.directory_id}<span class="chip accent" title="Le même code sert au SSO du compte de l’annuaire lié">Lié à l’annuaire</span>{/if}
									{#if locked(a.locked_until)}<span class="chip warn">Verrouillé jusqu’à {until(a.locked_until)}</span>{/if}
								</div>
							</td>
							<td class="hide-m">{a.totp ? a.recovery_codes : '—'}</td>
							<td class="hide-m small">{a.last_login_at ? relative(a.last_login_at) : 'jamais'}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</section>
		{#if can('admins.write')}
			<p class="muted small" style="margin-top: 10px">La double authentification d’un administrateur se réinitialise depuis <a href="/roles" class="lnk">Rôles d’administration</a>.</p>
		{/if}
	{/if}
{/if}

<style>
	.tools { margin: 0 0 14px; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
	.pills { display: flex; flex-wrap: wrap; gap: 6px; }
	.pill { font: inherit; font-size: 13px; border: 1px solid var(--border); background: var(--surface); border-radius: 999px; padding: 5px 12px; cursor: pointer; color: var(--text); }
	.pill.on { background: var(--accent-bg); border-color: #c7d2fe; color: var(--link); font-weight: 600; }
	.search { flex: 0 1 280px; }
	.kpi .num { font-size: 28px; font-weight: 700; margin-top: 4px; }
	.kpi .num.bad { color: var(--danger); }
	.kpi .num.warn { color: var(--warn); }
	.kv { display: grid; grid-template-columns: max-content 1fr; gap: 8px 16px; margin: 0; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; }
	.chips { display: flex; flex-wrap: wrap; gap: 4px; }
	.warn-text { color: var(--warn); font-weight: 600; }
	.only-m { display: none; }
	@media (max-width: 760px) {
		.only-m { display: inline-block; }
		.kv { grid-template-columns: 1fr; gap: 2px; }
		.kv dd { margin-bottom: 8px; }
	}
</style>
