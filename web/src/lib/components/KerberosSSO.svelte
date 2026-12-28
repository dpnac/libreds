<script lang="ts">
	// Kerberos sign-in to the SSO: the service account of the SSO name and
	// the switch. Computers of the domain sign in without a password.
	import { api, type SSOKerberos } from '#lib/api.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import { formatDate, relative } from '#lib/i18n.ts';
	import { toast } from '#lib/toast.svelte.ts';

	let { write }: { write: boolean } = $props();

	let k = $state<SSOKerberos | null>(null);
	let error = $state('');
	let busy = $state(false);

	$effect(() => {
		api<SSOKerberos>('GET', '/sso/kerberos')
			.then((r) => (k = r))
			.catch((e) => (error = dirErrorText(e)));
	});

	const host = $derived((k?.expected ?? '').replace(/^HTTP\//, ''));
	// Every name the account holds: the SSO's and its other endpoints.
	const hosts = $derived((k?.spns?.length ? k.spns : k?.expected ? [k.expected] : []).map((s) => s.replace(/^HTTP\//, '')).join(', ') || host);
	const chip = $derived.by((): [string, string] => {
		if (!k?.configured) return ['Non configurée', ''];
		if (k.stale) return ['Nom du SSO changé', 'warn'];
		return k.enabled ? ['Activée', 'ok'] : ['Désactivée', ''];
	});

	async function run(method: string, path: string, body: unknown, done: string) {
		error = '';
		busy = true;
		try {
			if (method === 'DELETE') {
				await api('DELETE', path);
				k = await api<SSOKerberos>('GET', '/sso/kerberos');
			} else {
				k = await api<SSOKerberos>(method, path, body);
			}
			toast(done);
		} catch (e) {
			error = dirErrorText(e);
		} finally {
			busy = false;
		}
	}
	const configure = () => run('POST', '/sso/kerberos/configure', undefined, k?.configured ? 'Compte Kerberos mis à jour' : 'Connexion Kerberos activée');
	const toggle = () => run('PUT', '/sso/kerberos', { enabled: !k?.enabled }, k?.enabled ? 'Connexion Kerberos désactivée' : 'Connexion Kerberos activée');
	function rotate() {
		if (!window.confirm('Renouveler la clé du compte ? L’ancienne reste acceptée 12 heures, le temps que les postes obtiennent de nouveaux tickets.')) return;
		run('POST', '/sso/kerberos/rotate', undefined, 'Clé renouvelée');
	}
	function remove() {
		if (!window.confirm(`Supprimer le compte ${k?.account} de l’annuaire ? La connexion Kerberos s’arrête immédiatement.`)) return;
		run('DELETE', '/sso/kerberos', undefined, 'Compte Kerberos supprimé');
	}
</script>

<section class="card pad stack" style="margin-top: 20px" aria-label="Connexion Kerberos">
	<div class="row" style="justify-content: space-between">
		<h2>Connexion Kerberos (ordinateurs du domaine)</h2>
		{#if k}<span class="chip {chip[1]}">{chip[0]}</span>{/if}
	</div>
	<p class="muted small" style="margin: 0">
		Sur un ordinateur joint au domaine, le navigateur présente le ticket Kerberos de la session : l’utilisateur ne saisit plus son mot de passe.
		La double authentification reste demandée, une fois par session. Ailleurs (téléphone, ordinateur hors du domaine), le formulaire habituel
		s’affiche.
	</p>
	{#if error}<div class="alert error">{error}</div>{/if}
	{#if k && !k.configured}
		<p class="small" style="margin: 0">
			LibreDS crée dans l’annuaire le compte d’ordinateur <span class="mono">LIBREDS-SSO$</span> portant le nom de service
			<span class="mono">{k.expected || 'HTTP/<nom du SSO>'}</span> (clés AES seulement, mot de passe aléatoire conservé chiffré).
		</p>
		{#if write}<div class="row"><button class="btnp" disabled={busy || !k.expected} onclick={configure}>Activer la connexion Kerberos</button></div>{/if}
	{:else if k}
		<dl class="kv small">
			<dt>Compte</dt><dd class="mono">{k.account}</dd>
			<dt>{k.spns.length > 1 ? 'Noms de service' : 'Nom de service'}</dt><dd class="mono">{k.spns.join(', ')}</dd>
			<dt>Royaume</dt><dd class="mono">{k.realm}</dd>
			<dt>Clé</dt><dd>version {k.kvno} · renouvelée {relative(k.rotated_at)}{#if k.rotated_at}<span class="muted"> ({formatDate(k.rotated_at)})</span>{/if}</dd>
		</dl>
		<p class="muted small" style="margin: 0">
			Les autres noms du SSO (points d’entrée de service « SSO ») sont ajoutés au compte et envoyés aux navigateurs des ordinateurs
			automatiquement, sans changer la clé.
		</p>
		{#if k.stale}
			<div class="alert warn small">
				Le nom du SSO a changé : le compte porte encore {k.spns.join(', ')}. Mettez-le à jour pour {k.expected}.
			</div>
		{/if}
		{#if k.missing?.length}
			<p class="muted small" style="margin: 0">
				Ajout en cours (dans la minute) : <span class="mono">{k.missing.join(', ')}</span>.
			</p>
		{/if}
		{#if k.taken?.length}
			<div class="alert warn small">
				{#each k.taken as t (t.principal)}
					<div><span class="mono">{t.principal}</span> appartient déjà au compte <span class="mono">{t.holder}</span> de l’annuaire : la connexion Kerberos ne fonctionne pas sous ce nom.</div>
				{/each}
				Retirez ce nom de service de l’autre compte, ou utilisez un autre nom pour le SSO. Nouvel essai toutes les heures.
			</div>
		{/if}
		{#if write}
			<div class="row" style="gap: 8px; flex-wrap: wrap">
				{#if k.stale}<button class="btnp" disabled={busy} onclick={configure}>Mettre à jour le compte</button>{/if}
				<button class="btn" disabled={busy} onclick={toggle}>{k.enabled ? 'Désactiver' : 'Activer'}</button>
				<button class="btn" disabled={busy} onclick={rotate}>Renouveler la clé</button>
				<button class="btn danger" disabled={busy} onclick={remove}>Supprimer le compte</button>
			</div>
		{/if}
		<details>
			<summary class="small">Navigateurs</summary>
			<div class="small stack" style="margin-top: 8px; gap: 6px">
				<p style="margin: 0">
					Les agents LibreDS autorisent <span class="mono">{hosts}</span> dans Edge et Chrome (Windows et Linux), Chromium et Firefox (Linux),
					dans la minute qui suit l’activation.
				</p>
				<p style="margin: 0">
					Autres ordinateurs du domaine : stratégie <span class="mono">AuthServerAllowlist</span> = <span class="mono">{hosts}</span> (Edge,
					Chrome), réglage <span class="mono">network.negotiate-auth.trusted-uris</span> = <span class="mono">{hosts}</span> (Firefox).
				</p>
				<p class="muted" style="margin: 0">
					Si l’un de ces noms est un alias DNS (CNAME), les navigateurs demandent un ticket pour le nom canonique : faites-en un
					enregistrement A.
				</p>
			</div>
		</details>
	{/if}
</section>
