<script lang="ts">
	// Smart card logon: settings, the integrated authority, the
	// controllers' KDC certificates and every enrolled card.
	import { onMount } from 'svelte';
	import { api, type Smartcard, type SmartcardKDC, type SmartcardSettings } from '#lib/api.ts';
	import { errorMessage, formatDate, formatDay, relative, smartcardKinds, smartcardReasons, smartcardStatus } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import SmartcardChange from '#lib/components/SmartcardChange.svelte';
	import SmartcardUnblockAdmin from '#lib/components/SmartcardUnblockAdmin.svelte';

	let settings = $state<SmartcardSettings | null>(null);
	let controllers = $state<SmartcardKDC[]>([]);
	let cards = $state<Smartcard[]>([]);
	let error = $state('');
	let filter = $state('');
	let statusFilter = $state('');
	let changing = $state<{ card: Smartcard; action: 'suspend' | 'revoke' } | null>(null);
	let unblocking = $state<Smartcard | null>(null);
	const canSettings = $derived(can('settings.write'));
	const canWrite = $derived(can('smartcards.write'));

	async function load() {
		try {
			settings = await api<SmartcardSettings>('GET', '/smartcards/settings');
			if (settings.enabled || settings.ca) {
				const [k, c] = await Promise.all([
					api<{ controllers: SmartcardKDC[] }>('GET', '/smartcards/controllers'),
					api<{ cards: Smartcard[] }>('GET', '/smartcards')
				]);
				controllers = k.controllers ?? [];
				cards = c.cards ?? [];
			}
			error = '';
		} catch (err) {
			error = errorMessage(err);
		}
	}
	onMount(load);

	let days = $state(365);
	$effect(() => {
		if (settings) days = settings.validity_days;
	});
	async function save(patch: Partial<Pick<SmartcardSettings, 'enabled' | 'validity_days' | 'self_enroll' | 'self_unblock' | 'allow_files'>>, done: string) {
		try {
			settings = await api<SmartcardSettings>('PUT', '/smartcards/settings', patch);
			toast(done);
		} catch (err) {
			error = errorMessage(err);
		}
		await load();
	}
	const dayOptions: [number, string][] = [
		[90, '3 mois'],
		[180, '6 mois'],
		[365, '1 an'],
		[730, '2 ans'],
		[1095, '3 ans']
	];

	async function resume(c: Smartcard) {
		try {
			await api('POST', `/smartcards/${c.id}/resume`);
			toast('Carte réactivée');
		} catch (err) {
			error = errorMessage(err);
		}
		await load();
	}
	function downloadCA() {
		if (!settings?.ca) return;
		const a = document.createElement('a');
		a.href = URL.createObjectURL(new Blob([settings.ca], { type: 'application/x-pem-file' }));
		a.download = 'libreds-smartcard-ca.crt';
		a.click();
	}
	const shown = $derived(
		cards.filter(
			(c) =>
				c.status !== 'pending' &&
				(!statusFilter || c.status === statusFilter) &&
				(!filter || `${c.login} ${c.upn} ${c.card_serial} ${c.card_model}`.toLowerCase().includes(filter.toLowerCase()))
		)
	);
	const count = (s: string) => cards.filter((c) => c.status === s).length;
	const expiringSoon = $derived(cards.filter((c) => c.status === 'active' && c.not_after && Date.parse(c.not_after) - Date.now() < 30 * 86400e3).length);
	function kdcState(k: SmartcardKDC): [string, string] {
		if (k.error) return ['Erreur', 'bad'];
		if (k.current) return ['À jour', 'ok'];
		return ['En attente', 'warn'];
	}
</script>

<svelte:head><title>Cartes à puce — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Authentification / Cartes à puce</div>
		<h1>Cartes à puce</h1>
		<p>
			Ouverture de session <b>Windows et Linux</b> et connexion à l’<b>authentification unique</b> (bouton « Se connecter avec une carte à
			puce », port 8444) avec une carte à puce, une clé PIV (YubiKey, Nitrokey, Token2…) ou un token USB, et son code PIN.
			LibreDS signe les certificats avec une <b>autorité dédiée</b>, publiée dans l’annuaire (NTAuth) et sur les postes ; les contrôleurs
			reçoivent leur certificat KDC et la liste de révocation. Les cartes sont préparées avec <code>libreds-cli smartcard enroll</code> et un
			code à usage unique, donné ici (fiche de l’utilisateur) ou par l’utilisateur lui-même dans Mon espace.
		</p>
	</div>
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

{#if settings}
	<section class="card pad stack" style="margin-bottom: 16px">
		<h2>Réglages</h2>
		<label class="row check">
			<input type="checkbox" checked={settings.enabled} disabled={!canSettings}
				onchange={(e) => save({ enabled: e.currentTarget.checked }, e.currentTarget.checked ? 'Cartes à puce activées' : 'Cartes à puce désactivées')} />
			<span><b>Activer l’ouverture de session par carte à puce</b> — l’autorité est créée à la première activation ; sa clé reste chiffrée et n’est jamais affichée</span>
		</label>
		<label class="field" style="width: 260px">
			Validité des certificats de carte
			<select class="inp" bind:value={days} disabled={!canSettings}
				onchange={() => save({ validity_days: days }, 'Validité des nouveaux certificats modifiée')}>
				{#each dayOptions as [d, label] (d)}<option value={d}>{label}</option>{/each}
				{#if !dayOptions.some(([d]) => d === days)}<option value={days}>{days} jours</option>{/if}
			</select>
		</label>
		<label class="row check">
			<input type="checkbox" checked={settings.self_enroll} disabled={!canSettings}
				onchange={(e) => save({ self_enroll: e.currentTarget.checked }, e.currentTarget.checked ? 'Enrôlement depuis Mon espace autorisé' : 'Enrôlement depuis Mon espace désactivé')} />
			<span><b>Enrôlement depuis Mon espace</b> — l’utilisateur obtient lui-même un code après sa double authentification</span>
		</label>
		<label class="row check">
			<input type="checkbox" checked={settings.self_unblock} disabled={!canSettings}
				onchange={(e) => save({ self_unblock: e.currentTarget.checked }, e.currentTarget.checked ? 'Déblocage depuis Mon espace autorisé' : 'Déblocage depuis Mon espace désactivé')} />
			<span><b>Déblocage du code PIN depuis Mon espace</b> — code PIN oublié ou bloqué : l’utilisateur obtient un code de déblocage après sa
				double authentification ; la carte PIV est débloquée sur le poste avec le PUK conservé par LibreDS, qui n’est jamais affiché</span>
		</label>
		<label class="row check">
			<input type="checkbox" checked={settings.allow_files} disabled={!canSettings}
				onchange={(e) => save({ allow_files: e.currentTarget.checked }, e.currentTarget.checked ? 'Fichiers .p12 autorisés' : 'Fichiers .p12 désactivés')} />
			<span><b>Fichier .p12 sur clé USB</b> — certificat dans un fichier protégé par mot de passe, pour la connexion SSO, le Wi-Fi / VPN
				(EAP-TLS) et la signature des e-mails, sans ouverture de session Windows ou Linux. <span class="warn-t">Moins sûr qu’une carte :
				le fichier peut être copié et son mot de passe essayé sans limite</span> ; la connexion SSO demande donc aussi la double
				authentification. Validité limitée à un an.</span>
		</label>
		<p class="muted small" style="margin: 0">
			Désactiver retire la configuration PKINIT des contrôleurs et la confiance des postes ; les cartes et l’autorité sont conservées.
			Modifié le {formatDate(settings.updated_at)}{settings.updated_by ? ` par ${settings.updated_by}` : ''}.
		</p>
	</section>

	{#if settings.ca}
		<div class="cols">
			<section class="card pad stack">
				<h2>Autorité</h2>
				<dl class="kv small">
					<dt>Nom</dt><dd>LibreDS Smart Card CA</dd>
					{#if settings.ca_not_after}<dt>Valable jusqu’au</dt><dd>{formatDay(settings.ca_not_after)}</dd>{/if}
					<dt>SHA-256</dt><dd class="mono fp">{settings.ca_sha256}</dd>
					<dt>Liste de révocation</dt><dd>n° {settings.crl_number}{settings.crl_updated_at ? `, publiée ${relative(settings.crl_updated_at)}` : ''}</dd>
				</dl>
				<div><button type="button" class="btn sm" onclick={downloadCA}>Télécharger le certificat</button></div>
				<p class="muted small" style="margin: 0">
					Publiée dans le magasin NTAuth et les autorités racines de l’annuaire ; les agents Windows l’ajoutent aussi au magasin NTAuth du poste,
					les agents Linux la donnent à SSSD avec la liste de révocation. La liste est refaite chaque jour et à chaque suspension ou révocation.
				</p>
			</section>

			<section class="card pad stack">
				<h2>Contrôleurs (PKINIT)</h2>
				{#each controllers as k (k.controller_id)}
					{@const [label, cls] = kdcState(k)}
					<div class="kdc">
						<div style="min-width: 0">
							<b>{k.hostname}</b> <span class="chip {cls}">{label}</span>
							<div class="muted small">
								Certificat KDC valable jusqu’au {formatDay(k.not_after)}{k.reported_at ? ` · compagnon vu ${relative(k.reported_at)}` : ''}
							</div>
							{#if k.error}<div class="small bad-t">{k.error}</div>{/if}
						</div>
					</div>
				{:else}
					<span class="muted small">Aucun contrôleur n’a encore son certificat KDC : il est demandé par le compagnon libreds-dc 0.8.0 à sa synchronisation suivante.</span>
				{/each}
				<p class="muted small" style="margin: 0">
					Le compagnon configure le KDC de Samba (PKINIT) avec ce certificat, l’autorité et la liste de révocation ; Samba est redémarré quand
					le certificat ou l’autorité changent, pas pour une nouvelle liste.
				</p>
			</section>
		</div>

		<section class="card" style="margin-top: 16px; overflow-x: auto">
			<div class="pad row" style="justify-content: space-between; gap: 12px">
				<div class="row" style="gap: 8px">
					<h2 style="margin: 0">Cartes</h2>
					<span class="chip ok">{count('active')} active{count('active') > 1 ? 's' : ''}</span>
					{#if count('suspended')}<span class="chip warn">{count('suspended')} suspendue{count('suspended') > 1 ? 's' : ''}</span>{/if}
					{#if expiringSoon}<span class="chip warn">{expiringSoon} à renouveler sous 30 jours</span>{/if}
				</div>
				<div class="row filters">
					<input class="inp" style="width: 230px" bind:value={filter} placeholder="Compte, numéro de carte…" aria-label="Filtrer les cartes" />
					<select class="inp" style="width: 170px" bind:value={statusFilter} aria-label="État">
						<option value="">Tous les états</option>
						<option value="active">Actives</option>
						<option value="suspended">Suspendues</option>
						<option value="revoked">Révoquées</option>
					</select>
				</div>
			</div>
			<table class="t" style="min-width: 760px">
				<thead><tr><th>Compte</th><th>Carte</th><th>État</th><th>Certificat</th><th>Enrôlée par</th><th></th></tr></thead>
				<tbody>
					{#each shown as c (c.id)}
						{@const [label, cls] = smartcardStatus[c.status] ?? [c.status, '']}
						<tr>
							<td><b>{c.login}</b><div class="muted small mono">{c.upn}</div></td>
							<td>{c.card_model || '—'}{c.card_version ? ` ${c.card_version}` : ''}<div class="muted small mono">{smartcardKinds[c.card_kind] ?? c.card_kind} · n° {c.card_serial}</div></td>
							<td><span class="chip {cls}">{label}</span>{#if c.reason}<div class="muted small">{smartcardReasons[c.reason] ?? c.reason}</div>{/if}</td>
							<td class="small">{c.not_after ? `jusqu’au ${formatDay(c.not_after)}` : '—'}</td>
							<td class="small">{c.enrolled_by || '—'}</td>
							<td class="actions">
								{#if canWrite}
									{#if c.status === 'active' && c.card_kind === 'piv'}<button type="button" class="lnk" onclick={() => (unblocking = c)}>Débloquer le PIN</button>{/if}
									{#if c.status === 'active'}<button type="button" class="lnk" onclick={() => (changing = { card: c, action: 'suspend' })}>Suspendre</button>{/if}
									{#if c.status === 'suspended'}<button type="button" class="lnk" onclick={() => resume(c)}>Réactiver</button>{/if}
									{#if c.status === 'active' || c.status === 'suspended'}<button type="button" class="lnk danger-t" onclick={() => (changing = { card: c, action: 'revoke' })}>Révoquer</button>{/if}
								{/if}
							</td>
						</tr>
					{:else}
						<tr><td colspan="6" class="muted small">Aucune carte. Donnez un code d’enrôlement depuis la fiche d’un utilisateur (Utilisateurs).</td></tr>
					{/each}
				</tbody>
			</table>
		</section>
	{/if}
{/if}

{#if changing}
	<SmartcardChange card={changing.card} action={changing.action} onclose={() => ((changing = null), load())} />
{/if}

{#if unblocking}
	<SmartcardUnblockAdmin card={unblocking} onclose={() => (unblocking = null)} />
{/if}

<style>
	.check { align-items: flex-start; gap: 10px; flex-wrap: nowrap; }
	.warn-t { color: var(--warn); }
	.cols { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(380px, 100%), 1fr)); gap: 16px; align-items: start; }
	.kv { display: grid; grid-template-columns: max-content 1fr; gap: 6px 16px; margin: 0; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; min-width: 0; }
	.fp { word-break: break-all; }
	.kdc { border-top: 1px solid var(--line); padding-top: 8px; }
	.kdc:first-of-type { border-top: 0; padding-top: 0; }
	.bad-t { color: var(--danger); }
	.danger-t { color: var(--danger); }
	.filters { gap: 8px; flex-wrap: nowrap; }
	@media (max-width: 640px) { .filters { flex-wrap: wrap; } .filters .inp { width: 100% !important; } }
	.actions { white-space: nowrap; text-align: right; }
	.actions .lnk + .lnk { margin-left: 10px; }
</style>
