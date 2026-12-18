<script lang="ts">
	// SSH certificate authority: on or off, certificate lifetime, the public
	// keys and what users and servers need.
	import { onMount } from 'svelte';
	import { api, type SSHCA, type SSHPermit, type SSHSettings } from '#lib/api.ts';
	import { errorMessage, formatDate } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';

	let settings = $state<SSHSettings | null>(null);
	let ca = $state<SSHCA | null>(null);
	let error = $state('');
	let copied = $state('');
	const canWrite = $derived(can('policies.write'));
	const origin = typeof window === 'undefined' ? '' : window.location.origin;

	async function load() {
		try {
			settings = await api<SSHSettings>('GET', '/ssh/settings');
			ca = settings.enabled ? await api<SSHCA>('GET', '/ssh/ca').catch(() => null) : null;
			error = '';
		} catch (err) {
			error = errorMessage(err);
		}
	}
	onMount(load);

	let hours = $state(12);
	$effect(() => {
		if (settings) hours = settings.user_validity_hours;
	});
	async function save(patch: { enabled?: boolean; user_validity_hours?: number; permit?: SSHPermit }, done: string) {
		try {
			settings = await api<SSHSettings>('PUT', '/ssh/settings', patch);
			toast(done);
			await load();
		} catch (err) {
			error = errorMessage(err);
			await load();
		}
	}
	const hourOptions = [1, 2, 4, 8, 12, 24];
	// OpenSSH extensions of the user certificates.
	const permits: { key: keyof SSHPermit; label: string; hint: string }[] = [
		{ key: 'pty', label: 'Terminal', hint: 'session interactive (sans terminal : commandes et transferts seulement)' },
		{ key: 'agent_forwarding', label: 'Transfert de l’agent SSH', hint: 'rebond vers d’autres serveurs avec les clés du poste' },
		{ key: 'port_forwarding', label: 'Transfert de ports', hint: 'tunnels -L, -R et -D' },
		{ key: 'x11_forwarding', label: 'Transfert X11', hint: 'applications graphiques du serveur affichées sur le poste' },
		{ key: 'user_rc', label: 'Script ~/.ssh/rc', hint: 'exécuté à l’ouverture de la session' }
	];
	function setPermit(key: keyof SSHPermit, on: boolean) {
		if (!settings) return;
		const label = permits.find((p) => p.key === key)?.label ?? key;
		save({ permit: { ...settings.permit, [key]: on } }, `${label} ${on ? 'autorisé' : 'interdit'} dans les nouveaux certificats`);
	}
	async function copy(what: string, text: string) {
		await navigator.clipboard.writeText(text);
		copied = what;
	}
</script>

<svelte:head><title>Autorité SSH — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Authentification / Autorité SSH</div>
		<h1>Autorité SSH</h1>
		<p>
			LibreDS signe des <b>certificats SSH courts</b> pour les comptes de l’annuaire : l’utilisateur les obtient depuis Mon espace ou avec
			<code>libreds-cli ssh login</code>, après sa connexion SSO. Les serveurs Linux inscrits les acceptent sans <code>authorized_keys</code> à
			distribuer et présentent un certificat d’hôte. Les clés et mots de passe existants continuent de fonctionner.
		</p>
	</div>
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

{#if settings}
	<section class="card pad stack" style="margin-bottom: 16px">
		<h2>Réglages</h2>
		<label class="row check">
			<input type="checkbox" checked={settings.enabled} disabled={!canWrite}
				onchange={(e) => save({ enabled: e.currentTarget.checked }, e.currentTarget.checked ? 'Autorité SSH activée' : 'Autorité SSH désactivée')} />
			<span><b>Activer l’autorité SSH</b> — les clés de l’autorité sont créées à la première activation, conservées chiffrées et jamais affichées</span>
		</label>
		<label class="field" style="width: 260px">
			Validité des certificats d’utilisateur
			<select class="inp" bind:value={hours} disabled={!canWrite}
				onchange={() => save({ user_validity_hours: hours }, `Certificats valables ${hours} heure${hours > 1 ? 's' : ''}`)}>
				{#each hourOptions as h (h)}<option value={h}>{h} heure{h > 1 ? 's' : ''}</option>{/each}
			</select>
		</label>
		<fieldset class="stack permits">
			<legend><b>Autorisé par les certificats d’utilisateur</b></legend>
			{#each permits as p (p.key)}
				<label class="row check">
					<input type="checkbox" checked={settings.permit[p.key]} disabled={!canWrite}
						onchange={(e) => setPermit(p.key, e.currentTarget.checked)} />
					<span>{p.label} <span class="muted small">— {p.hint}</span></span>
				</label>
			{/each}
			<p class="muted small" style="margin: 0">S’applique aux certificats émis ensuite ; ceux déjà émis gardent leurs droits jusqu’à leur expiration.</p>
		</fieldset>
		<p class="muted small" style="margin: 0">
			Les certificats encore valables d’un compte désactivé, supprimé ou dont le mot de passe est réinitialisé sont révoqués : les serveurs les
			refusent dès leur synchronisation suivante (une minute au plus, agent 0.7.6 ou plus récent). Une courte durée limite aussi l’usage d’une clé
			perdue. Désactiver l’autorité retire sa configuration des serveurs. Modifié le {formatDate(settings.updated_at)}{settings.updated_by ? ` par ${settings.updated_by}` : ''}.
		</p>
	</section>

	{#if settings.enabled}
		<section class="card pad stack" style="margin-bottom: 16px">
			<h2>Utilisateurs</h2>
			<p class="small" style="margin: 0">
				Sur son poste, l’utilisateur installe <b>libreds-cli</b> (paquet <code>libreds-cli</code> du dépôt APT, ou archive de la release pour
				macOS et Windows), puis :
			</p>
			<div class="code-row">
				<code class="mono">libreds-cli ssh login --url {origin}</code>
				<button type="button" class="btn sm" onclick={() => copy('login', `libreds-cli ssh login --url ${origin}`)}>{copied === 'login' ? 'Copié' : 'Copier'}</button>
			</div>
			<p class="muted small" style="margin: 0">
				La commande affiche un code à valider dans Mon espace, puis ajoute la clé et son certificat à ssh-agent. Le certificat porte le nom du
				compte seul et <code>compte@domaine</code> : il n’ouvre que les sessions de ce compte, jamais <code>root</code> ni un compte local.
				<code>libreds-cli ssh known-hosts</code> ajoute la ligne ci-dessous à <code>~/.ssh/known_hosts</code>.
			</p>
		</section>

		{#if ca}
			<section class="card pad stack">
				<h2>Clés publiques</h2>
				{#each [['user', 'Autorité des utilisateurs (reconnue par les serveurs)', ca.user_ca], ['host', 'Autorité des serveurs (reconnue par les postes)', ca.host_ca], ['known', 'Ligne known_hosts', ca.known_hosts]] as [key, label, value] (key)}
					<div class="stack" style="gap: 4px">
						<b class="small">{label}</b>
						<div class="code-row">
							<code class="mono key">{value}</code>
							<button type="button" class="btn sm" onclick={() => copy(key, value)}>{copied === key ? 'Copié' : 'Copier'}</button>
						</div>
					</div>
				{/each}
				<p class="muted small" style="margin: 0">
					Serveurs : l’agent libreds-agent 0.6.0 ou plus récent configure sshd (<code>/etc/ssh/sshd_config.d/libreds.conf</code>) et installe le
					certificat d’hôte de la clé ed25519, valable 90 jours et renouvelé automatiquement. Les contrôleurs de domaine ne sont pas concernés.
				</p>
			</section>
		{/if}
	{/if}
{/if}

<style>
	.check { align-items: flex-start; gap: 10px; flex-wrap: nowrap; }
	.code-row { display: flex; gap: 8px; align-items: flex-start; }
	.code-row code { flex: 1; min-width: 0; background: #f9fafb; border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; font-size: 13px; overflow-wrap: anywhere; }
	.key { word-break: break-all; }
	.permits { border: 1px solid var(--line); border-radius: 8px; padding: 10px 14px; gap: 8px; margin: 0; }
	.permits legend { padding: 0 4px; }
</style>
