<script lang="ts">
	import { onMount } from 'svelte';
	import { api, type Device, type DeviceSettings, type DeviceToken, type DirOU, type SystemInfo } from '#lib/api.ts';
	import { formatDate, relative } from '#lib/i18n.ts';
	import { auth, can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { dirErrorText, ouPath, baseDN } from '#lib/directory.ts';
	import Modal from '#lib/components/Modal.svelte';

	let devices = $state<Device[] | null>(null);
	let tokens = $state<DeviceToken[]>([]);
	let settings = $state<DeviceSettings | null>(null);
	const org = $derived(auth.session?.organization);
	let error = $state('');

	const canWrite = $derived(can('devices.write'));
	const canPolicies = $derived(can('policies.write'));

	async function load() {
		error = '';
		try {
			const [d, t, s] = await Promise.all([
				api<{ devices: Device[] | null }>('GET', '/devices'),
				api<{ tokens: DeviceToken[] | null }>('GET', '/devices/tokens'),
				api<DeviceSettings>('GET', '/devices/settings')
			]);
			devices = d.devices ?? [];
			tokens = t.tokens ?? [];
			settings = s;
		} catch (err) {
			error = dirErrorText(err);
		}
	}

	// Release candidates are published in the test channel only.
	let channel = $state('stable');
	onMount(() => {
		load();
		api<SystemInfo>('GET', '/system')
			.then((r) => (channel = /-|dev/.test(r.version) ? 'test' : 'stable'))
			.catch(() => {});
		const timer = setInterval(load, 30000);
		return () => clearInterval(timer);
	});

	function deviceState(d: Device): [string, string, string] {
		if (d.last_error) return ['Erreur', 'bad', d.last_error];
		if (!d.last_seen_at || Date.now() - new Date(d.last_seen_at).getTime() > 10 * 60000) return ['Injoignable', 'warn', 'L’agent ne s’est pas manifesté depuis plus de 10 minutes.'];
		if (!d.up_to_date) return ['En attente', 'warn', 'Les dernières règles seront appliquées à la prochaine synchronisation (une minute au plus).'];
		return ['À jour', 'ok', 'Les règles actuelles sont appliquées.'];
	}

	async function saveShortNames(v: boolean) {
		try {
			settings = await api<DeviceSettings>('PUT', '/devices/settings', { short_names: v });
			toast(v ? 'Noms courts activés sur les serveurs' : 'Noms complets (nom@domaine) sur les serveurs');
		} catch (err) {
			error = dirErrorText(err);
			await load();
		}
	}

	async function remove(d: Device) {
		if (!window.confirm(`Supprimer ${d.name} ? Son compte d’ordinateur est supprimé de l’annuaire : plus aucun compte du domaine ne pourra s’y connecter.`)) return;
		try {
			await api('DELETE', `/devices/${d.id}`);
			toast(`${d.name} supprimé`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}

	// ------------------------------------------------------- tokens
	let tOpen = $state(false);
	let tName = $state('');
	let tHours = $state(24);
	let tUses = $state(1);
	let tOU = $state('');
	let tError = $state('');
	let ous = $state<DirOU[]>([]);
	let created = $state<{ name: string; value: string; url: string; ca_sha256?: string } | null>(null);
	let copied = $state('');

	async function openToken() {
		tName = '';
		tHours = 24;
		tUses = 1;
		tOU = '';
		tError = '';
		tOpen = true;
		if (can('users.read') && ous.length === 0) {
			api<{ ous: DirOU[] | null }>('GET', '/ous')
				.then((r) => (ous = (r.ous ?? []).filter((o) => !o.builtin)))
				.catch(() => {});
		}
	}
	async function createToken(e: SubmitEvent) {
		e.preventDefault();
		tError = '';
		try {
			const r = await api<{ token: DeviceToken; value: string; url: string; ca_sha256?: string }>('POST', '/devices/tokens', {
				name: tName.trim(),
				expires_in_hours: tHours,
				uses: tUses,
				ou: tOU
			});
			created = { name: r.token.name, value: r.value, url: r.url || location.origin, ca_sha256: r.ca_sha256 };
			copied = '';
			tOpen = false;
			await load();
		} catch (err) {
			tError = dirErrorText(err);
		}
	}
	async function revoke(t: DeviceToken) {
		if (!window.confirm(`Révoquer le jeton « ${t.name} » ? Les serveurs déjà inscrits ne sont pas touchés.`)) return;
		try {
			await api('DELETE', `/devices/tokens/${t.id}`);
			toast(`Jeton « ${t.name} » révoqué`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function copy(what: string, text: string) {
		await navigator.clipboard.writeText(text);
		copied = what;
	}

	const aptCommands = $derived(`sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://libreds.dpnac.fr/key.asc | sudo tee /etc/apt/keyrings/libreds.asc > /dev/null
sudo tee /etc/apt/sources.list.d/libreds.sources > /dev/null <<'EOF'
Types: deb
URIs: https://libreds.dpnac.fr/apt
Suites: trixie
Components: ${channel}
Signed-By: /etc/apt/keyrings/libreds.asc
EOF
sudo apt update && sudo apt install libreds-agent`);
	// With automatic TLS the agent pins the console's internal CA.
	const joinCommand = $derived.by(() => {
		if (!created) return '';
		const pin = created.ca_sha256 && created.url.startsWith('https://') ? ` \\\n  --ca-sha256 ${created.ca_sha256}` : '';
		return `sudo libreds-agent join --url ${created.url} \\\n  --token ${created.value}${pin}`;
	});
	const tokenState = (t: DeviceToken) =>
		t.uses_left < 1 ? 'épuisé' : new Date(t.expires_at).getTime() < Date.now() ? 'expiré' : `${t.uses_left} restant${t.uses_left > 1 ? 's' : ''}`;
	const base = $derived(ous[0] ? baseDN(ous[0].dn) : '');
</script>

<svelte:head><title>Serveurs Linux — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Appareils / Serveurs Linux</div>
		<h1>Serveurs Linux</h1>
		<p>
			Serveurs joints au domaine{#if org}{' '}<b>{org.ad_domain}</b>{/if} par l’agent <code>libreds-agent</code> : un jeton suffit, aucun mot de
			passe d’administrateur du domaine n’est saisi sur le serveur. L’agent applique ensuite les
			<a href="/hbac">règles d’accès</a> et les <a href="/sudo">règles sudo</a>, et corrige toute modification locale.
		</p>
	</div>
	{#if canWrite}<button type="button" class="btnp" onclick={openToken}>+ Ajouter un serveur</button>{/if}
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

{#if settings}
	<section class="card pad" style="margin-bottom: 16px">
		<label class="row" style="align-items: flex-start; gap: 10px; flex-wrap: nowrap">
			<input type="checkbox" checked={settings.short_names} disabled={!canPolicies} onchange={(e) => saveShortNames(e.currentTarget.checked)} />
			<span>
				<b>Noms courts sur les serveurs</b><br />
				<span class="muted small">
					Les comptes se connectent avec leur seul identifiant (<span class="mono">ssh p.martin@serveur</span>, dossier
					<span class="mono">/home/p.martin</span>) plutôt qu’avec <span class="mono">p.martin@{org?.ad_domain ?? 'domaine'}</span>. Le changement
					s’applique à tous les serveurs en une minute ; les dossiers personnels déjà créés ne sont pas déplacés.
				</span>
			</span>
		</label>
	</section>
{/if}

{#if devices}
	<section class="card">
		<div class="row" style="justify-content: space-between; padding: 14px 20px">
			<h2>{devices.length} serveur{devices.length > 1 ? 's' : ''}</h2>
		</div>
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 760px">
				<thead>
					<tr>
						<th>Nom</th>
						<th>Système</th>
						<th>Adresse</th>
						<th>Dernier contact</th>
						<th>État</th>
						{#if canWrite}<th></th>{/if}
					</tr>
				</thead>
				<tbody>
					{#each devices as d (d.id)}
						{@const [label, cls, help] = deviceState(d)}
						<tr>
							<td><b class="mono nowrap">{d.dns_host_name || d.name}</b><div class="muted small">inscrit le {formatDate(d.enrolled_at)}</div></td>
							<td class="small">{d.facts.os || '—'}<div class="muted">{d.facts.kernel}{d.facts.agent_version ? ` · agent ${d.facts.agent_version}` : ''}</div></td>
							<td class="mono small">{d.facts.addresses?.length ? d.facts.addresses.join(', ') : d.last_seen_ip || '—'}</td>
							<td class="small">{relative(d.last_seen_at)}</td>
							<td><span class="chip {cls}" title={help}>{label}</span>{#if d.last_error}<div class="small bad-t err">{d.last_error}</div>{/if}</td>
							{#if canWrite}<td style="text-align: right"><button type="button" class="lnk bad-t" onclick={() => remove(d)}>Supprimer</button></td>{/if}
						</tr>
					{:else}
						<tr><td colspan="6" class="muted small">Aucun serveur. « Ajouter un serveur » crée un jeton et la commande à lancer sur le serveur.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/if}

{#if tokens.length}
	<section class="card pad" style="margin-top: 16px">
		<h2>Jetons d’enrôlement</h2>
		<div style="overflow-x: auto; margin-top: 10px">
			<table class="t" style="min-width: 620px">
				<thead>
					<tr><th>Nom</th><th>Expire</th><th>Utilisations</th><th>Créé par</th>{#if canWrite}<th></th>{/if}</tr>
				</thead>
				<tbody>
					{#each tokens as t (t.id)}
						<tr>
							<td><b>{t.name}</b>{#if t.ou}<div class="muted small">{ouPath(t.ou, baseDN(t.ou))}</div>{/if}</td>
							<td class="small">{formatDate(t.expires_at)}</td>
							<td class="small">{t.used} utilisé{t.used > 1 ? 's' : ''} · {tokenState(t)}</td>
							<td class="small">{t.created_by}</td>
							{#if canWrite}<td style="text-align: right"><button type="button" class="lnk bad-t" onclick={() => revoke(t)}>Révoquer</button></td>{/if}
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/if}

{#if tOpen}
	<Modal title="Ajouter un serveur" onclose={() => (tOpen = false)}>
		<form class="stack" onsubmit={createToken}>
			<p class="muted small" style="margin: 0">
				Le jeton permet d’inscrire un ou plusieurs serveurs Debian ou Ubuntu. Leur nom d’hôte devient le nom de l’ordinateur dans l’annuaire (15
				caractères au plus).
			</p>
			<label class="field">Nom du jeton<input class="inp" bind:value={tName} maxlength="64" placeholder="Serveurs web" autocomplete="off" required /></label>
			<div class="row" style="gap: 12px">
				<label class="field" style="flex: 1">
					Validité
					<select class="inp" bind:value={tHours}>
						<option value={1}>1 heure</option>
						<option value={24}>24 heures</option>
						<option value={168}>7 jours</option>
						<option value={720}>30 jours</option>
					</select>
				</label>
				<label class="field" style="flex: 1">Nombre de serveurs<input class="inp" type="number" min="1" max="1000" bind:value={tUses} /></label>
			</div>
			{#if ous.length}
				<label class="field">
					Unité d’organisation des comptes d’ordinateur
					<select class="inp" bind:value={tOU}>
						<option value="">Computers (par défaut)</option>
						{#each ous as o (o.id)}<option value={o.dn}>{ouPath(o.dn, base)}</option>{/each}
					</select>
				</label>
			{/if}
			{#if tError}<div class="alert error">{tError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (tOpen = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!tName.trim()}>Créer le jeton</button>
			</div>
		</form>
	</Modal>
{/if}

{#if created}
	<Modal title="Inscrire un serveur — {created.name}" onclose={() => ((created = null), (copied = ''))}>
		<div class="stack">
			<p style="margin: 0"><b>1.</b> Sur le serveur, installez l’agent depuis le dépôt LibreDS :</p>
			<pre class="snippet">{aptCommands}</pre>
			<div class="row"><button type="button" class="btn sm" onclick={() => copy('apt', aptCommands)}>{copied === 'apt' ? 'Copié' : 'Copier'}</button></div>
			<p style="margin: 0"><b>2.</b> Joignez-le au domaine (le jeton ne sera plus affiché) :</p>
			<pre class="snippet secret">{joinCommand}</pre>
			<div class="row"><button type="button" class="btn" onclick={() => copy('join', joinCommand)}>{copied === 'join' ? 'Copié' : 'Copier la commande'}</button></div>
			<p class="muted small" style="margin: 0">
				L’agent dirige les requêtes DNS du domaine et l’horloge vers les contrôleurs (<span class="mono">--no-dns</span>,
				<span class="mono">--no-ntp</span> pour les laisser), joint le serveur avec un mot de passe à usage unique, configure SSSD, sudo et la
				création des dossiers personnels, puis le serveur apparaît dans cette liste.
			</p>
		</div>
	</Modal>
{/if}

<style>
	.secret { overflow-wrap: anywhere; word-break: break-all; white-space: pre-wrap; }
	.snippet { margin: 0; padding: 10px 12px; border-radius: 8px; background: var(--bg); font-size: 12px; overflow-x: auto; }
	.err { max-width: 280px; overflow-wrap: anywhere; margin-top: 4px; }
	.bad-t { color: var(--danger); }
	.nowrap { white-space: nowrap; }
</style>
