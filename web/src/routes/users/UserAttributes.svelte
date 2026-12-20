<script lang="ts">
	import { onMount } from 'svelte';
	import { api, ApiError, type DirAttribute, type DirUser } from '#lib/api.ts';
	import { formatDate } from '#lib/i18n.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import Modal from '#lib/components/Modal.svelte';

	let { user, onclose }: { user: DirUser; onclose: () => void } = $props();

	let attrs = $state<DirAttribute[]>([]);
	let loaded = $state(false);
	let error = $state('');
	let query = $state('');
	let copied = $state('');

	// Attributes shown first, in this order, with a French label.
	const main: [string, string][] = [
		['cn', 'Nom commun'],
		['sAMAccountName', 'Identifiant (pré-Windows 2000)'],
		['userPrincipalName', 'UPN'],
		['givenName', 'Prénom'],
		['sn', 'Nom'],
		['displayName', 'Nom affiché'],
		['initials', 'Initiales'],
		['mail', 'E-mail'],
		['proxyAddresses', 'Adresses'],
		['title', 'Fonction'],
		['department', 'Service'],
		['company', 'Société'],
		['physicalDeliveryOfficeName', 'Bureau'],
		['telephoneNumber', 'Téléphone'],
		['mobile', 'Mobile'],
		['manager', 'Responsable'],
		['description', 'Description'],
		['distinguishedName', 'DN'],
		['memberOf', 'Membre de'],
		['userAccountControl', 'Contrôle du compte'],
		['objectGUID', 'GUID'],
		['objectSid', 'SID']
	];
	const labels = new Map(main.map(([n, l]) => [n.toLowerCase(), l]));
	const order = new Map(main.map(([n], i) => [n.toLowerCase(), i]));
	const extraLabels: Record<string, string> = {
		accountexpires: 'Expiration du compte',
		pwdlastset: 'Mot de passe changé',
		lastlogon: 'Dernière connexion (ce contrôleur)',
		lastlogontimestamp: 'Dernière connexion (répliquée)',
		badpasswordtime: 'Dernier mot de passe faux',
		badpwdcount: 'Mots de passe faux',
		lockouttime: 'Verrouillé le',
		logoncount: 'Nombre de connexions',
		whencreated: 'Créé le',
		whenchanged: 'Modifié le',
		'msds-user-account-control-computed': 'État calculé',
		'msds-userpasswordexpirytimecomputed': 'Expiration du mot de passe',
		'msds-resultantpso': 'Stratégie de mot de passe appliquée',
		primarygroupid: 'Groupe principal (RID)',
		objectclass: 'Classes',
		objectcategory: 'Catégorie',
		homedirectory: 'Dossier personnel',
		homedrive: 'Lecteur personnel',
		scriptpath: 'Script de connexion',
		profilepath: 'Profil',
		usercertificate: 'Certificats',
		thumbnailphoto: 'Photo',
		loginshell: 'Shell',
		unixhomedirectory: 'Dossier personnel Unix',
		uidnumber: 'UID',
		gidnumber: 'GID'
	};
	const label = (name: string) => labels.get(name.toLowerCase()) ?? extraLabels[name.toLowerCase()] ?? '';

	onMount(async () => {
		try {
			attrs = (await api<{ attributes: DirAttribute[] }>('GET', `/users/${user.id}/attributes`)).attributes;
		} catch (e) {
			error = e instanceof ApiError ? dirErrorText(e) : 'Lecture impossible.';
		} finally {
			loaded = true;
		}
	});

	const q = $derived(query.trim().toLowerCase());
	const matches = (a: DirAttribute) =>
		!q || a.name.toLowerCase().includes(q) || label(a.name).toLowerCase().includes(q) ||
		a.values.some((v) => a.kind !== 'binary' && v.toLowerCase().includes(q)) ||
		(a.decoded ?? []).some((v) => a.kind !== 'binary' && v.toLowerCase().includes(q));
	const pinned = $derived(attrs.filter((a) => order.has(a.name.toLowerCase()) && matches(a))
		.sort((a, b) => order.get(a.name.toLowerCase())! - order.get(b.name.toLowerCase())!));
	const others = $derived(attrs.filter((a) => !order.has(a.name.toLowerCase()) && matches(a)));

	/** Text of an attribute for the clipboard: its readable form when it has one. */
	function plain(a: DirAttribute): string {
		return a.values.map((v, i) => {
			const d = a.decoded?.[i];
			if (a.kind === 'guid' || a.kind === 'sid') return d || v;
			return v;
		}).join('\n');
	}

	async function copy(text: string, key: string) {
		await navigator.clipboard.writeText(text);
		copied = key;
		setTimeout(() => { if (copied === key) copied = ''; }, 1500);
	}

	function copyAll() {
		const lines = ['dn: ' + user.dn];
		for (const a of attrs) {
			if (a.name.toLowerCase() === 'distinguishedname') continue;
			const vs = a.kind === 'guid' || a.kind === 'sid' ? (a.decoded ?? a.values) : a.values;
			for (const v of vs) lines.push(a.kind === 'binary' ? `${a.name}:: ${v}` : `${a.name}: ${v}`);
		}
		copy(lines.join('\n') + '\n', '*');
	}

	function size(n: string): string {
		const b = Number(n);
		return b < 1024 ? `${b} octets` : `${(b / 1024).toFixed(1).replace('.', ',')} Kio`;
	}
</script>

{#snippet row(a: DirAttribute)}
	<div class="attr">
		<div class="name">
			<span class="mono">{a.name}</span>
			{#if label(a.name)}<span class="muted small">{label(a.name)}</span>{/if}
		</div>
		<div class="vals">
			{#each a.values as v, i (i)}
				{@const d = a.decoded?.[i]}
				<div class="val">
					{#if a.kind === 'time'}
						<span>{d ? formatDate(d) : 'jamais'}</span> <span class="muted small mono">{v}</span>
					{:else if a.kind === 'flags'}
						{@const flags = (d ?? '').split(', ').filter(Boolean)}
						{#if flags.length}<span class="flags">{#each flags as f (f)}<span class="chip">{f}</span>{/each}</span>{:else}<span class="muted">aucun indicateur</span>{/if}
						<span class="muted small mono">{v}</span>
					{:else if a.kind === 'guid' || a.kind === 'sid'}
						<span class="mono">{d || v}</span>
					{:else if a.kind === 'binary'}
						<span class="muted">binaire, {size(d ?? '0')}</span>
					{:else}
						<span class="mono text">{v}</span>
					{/if}
				</div>
			{/each}
		</div>
		<button type="button" class="btn sm cp" title="Copier la valeur{a.kind === 'binary' ? ' (base64)' : ''}" onclick={() => copy(plain(a), a.name)}>{copied === a.name ? 'Copié' : 'Copier'}</button>
	</div>
{/snippet}

<Modal title="Détails de {user.display_name || user.login}" wide {onclose}>
	<div class="stack">
		<div class="row tools">
			<input class="inp" type="search" placeholder="Filtrer (nom, libellé ou valeur)" aria-label="Filtrer les attributs" bind:value={query} />
			<button type="button" class="btn" onclick={copyAll} disabled={!attrs.length}>{copied === '*' ? 'Copié' : 'Copier tout (LDIF)'}</button>
		</div>
		{#if !loaded}
			<p class="muted">Lecture de l’annuaire…</p>
		{:else if error}
			<div class="alert error">{error}</div>
		{:else}
			<p class="muted small" style="margin: 0">{attrs.length} attributs lus dans l’annuaire. Les empreintes de mot de passe ne sont jamais affichées.</p>
			<div class="list">
				{#if pinned.length}
					<h3>Principaux</h3>
					{#each pinned as a (a.name)}{@render row(a)}{/each}
				{/if}
				{#if others.length}
					<h3>Tous les autres attributs</h3>
					{#each others as a (a.name)}{@render row(a)}{/each}
				{/if}
				{#if !pinned.length && !others.length}<p class="muted">Aucun attribut ne correspond.</p>{/if}
			</div>
		{/if}
	</div>
</Modal>

<style>
	.tools { flex-wrap: nowrap; }
	.tools input { flex: 1; min-width: 0; }
	.list { max-height: min(62vh, 640px); overflow-y: auto; border: 1px solid var(--border); border-radius: 10px; }
	h3 { position: sticky; top: 0; z-index: 1; margin: 0; padding: 8px 12px; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); background: var(--bg, #f8fafc); border-bottom: 1px solid var(--border); }
	.attr { display: grid; grid-template-columns: minmax(150px, 230px) 1fr auto; gap: 4px 14px; align-items: start; padding: 8px 12px; border-bottom: 1px solid var(--border); }
	.attr:last-child { border-bottom: 0; }
	.name { display: flex; flex-direction: column; min-width: 0; overflow-wrap: anywhere; }
	.name .mono { font-weight: 600; font-size: 13px; }
	.vals { min-width: 0; display: flex; flex-direction: column; gap: 3px; font-size: 13px; }
	.val { overflow-wrap: anywhere; }
	.text { white-space: pre-wrap; }
	.flags { display: inline-flex; flex-wrap: wrap; gap: 4px; margin-right: 6px; }
	.cp { white-space: nowrap; }
	@media (max-width: 560px) {
		.attr { grid-template-columns: 1fr auto; }
		.name { grid-column: 1; }
		.cp { grid-column: 2; grid-row: 1; }
		.vals { grid-column: 1 / -1; }
		.tools { flex-wrap: wrap; }
		.tools .btn { width: 100%; }
	}
</style>
