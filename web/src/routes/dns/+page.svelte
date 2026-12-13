<script lang="ts">
	import { onMount } from 'svelte';
	import { api, ApiError, type DNSRecord, type DNSZone } from '#lib/api.ts';
	import { auth, can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import Modal from '#lib/components/Modal.svelte';

	let zones = $state<DNSZone[]>([]);
	let zone = $state('');
	let records = $state<DNSRecord[]>([]);
	let loaded = $state(false);
	let notReady = $state(false);
	let error = $state('');
	let origin = $state<'all' | 'manual' | 'samba' | 'dynamic'>('all');
	let query = $state('');

	const canWrite = $derived(can('dns.write'));

	async function loadRecords() {
		try {
			records = (await api<{ records: DNSRecord[] }>('GET', `/dns/zones/${encodeURIComponent(zone)}/records`)).records;
			error = '';
		} catch (e) {
			error = dirErrorText(e);
		}
	}

	onMount(async () => {
		try {
			zones = (await api<{ zones: DNSZone[] }>('GET', '/dns/zones')).zones;
			const domain = auth.session?.organization?.ad_domain;
			zone = zones.find((z) => z.name === domain)?.name ?? zones[0]?.name ?? '';
			if (zone) await loadRecords();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'directory_not_ready') notReady = true;
			else error = dirErrorText(e);
		} finally {
			loaded = true;
		}
	});

	const labels: Record<DNSRecord['origin'], [string, string]> = {
		manual: ['manuel', 'ok'],
		samba: ['Samba', ''],
		dynamic: ['dynamique', 'accent']
	};
	const counts = $derived({
		all: records.length,
		manual: records.filter((r) => r.origin === 'manual').length,
		samba: records.filter((r) => r.origin === 'samba').length,
		dynamic: records.filter((r) => r.origin === 'dynamic').length
	});
	const pills: [typeof origin, string][] = [
		['all', 'Tous'],
		['manual', 'Manuels'],
		['dynamic', 'Dynamiques'],
		['samba', 'Samba']
	];
	const shown = $derived(
		records.filter((r) => {
			if (origin !== 'all' && r.origin !== origin) return false;
			const q = query.trim().toLowerCase();
			return !q || r.name.toLowerCase().includes(q) || r.value.toLowerCase().includes(q) || r.type.toLowerCase() === q;
		})
	);
	const fqdn = (name: string) => (name === '@' ? zone : `${name}.${zone}`);

	// ------------------------------------------------------------ creation
	const types = ['A', 'AAAA', 'CNAME', 'TXT', 'SRV', 'MX', 'PTR'];
	const hints: Record<string, [string, string]> = {
		A: ['192.168.1.30', 'Adresse IPv4.'],
		AAAA: ['2001:db8::30', 'Adresse IPv6.'],
		CNAME: ['srv-web-01', 'Nom cible ; sans point, il est pris dans la zone.'],
		TXT: ['v=spf1 -all', 'Texte libre.'],
		SRV: ['0 5 443 srv-web-01', 'Priorité, poids, port et cible.'],
		MX: ['10 mail.entreprise.fr', 'Préférence et serveur de messagerie.'],
		PTR: ['srv-web-01.entreprise.lan', 'Nom complet (zones inverses).']
	};
	let creating = $state(false);
	let nName = $state('');
	let nType = $state('A');
	let nValue = $state('');
	let nTTL = $state('');
	let nError = $state('');
	let nBusy = $state(false);

	function openCreate() {
		nName = nValue = nTTL = nError = '';
		nType = 'A';
		creating = true;
	}

	async function create(e: SubmitEvent) {
		e.preventDefault();
		nError = '';
		if (!nName.trim() || !nValue.trim()) {
			nError = 'Nom et valeur sont obligatoires.';
			return;
		}
		nBusy = true;
		try {
			await api('POST', `/dns/zones/${encodeURIComponent(zone)}/records`, { name: nName, type: nType, value: nValue, ttl: Number(nTTL) || 0 });
			creating = false;
			toast(`Enregistrement ajouté à la zone ${zone}`);
			await loadRecords();
		} catch (err) {
			nError = dirErrorText(err);
		} finally {
			nBusy = false;
		}
	}

	async function remove(r: DNSRecord) {
		if (!window.confirm(`Supprimer ${fqdn(r.name)} ${r.type} ${r.value} ?`)) return;
		try {
			await api('DELETE', `/dns/zones/${encodeURIComponent(zone)}/records/${r.id}`);
			toast(`Enregistrement ${r.name} ${r.type} supprimé`);
			await loadRecords();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
</script>

<svelte:head><title>DNS — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Infrastructure / DNS</div>
		<h1>Zone {zone || auth.session?.organization?.ad_domain || ''}</h1>
		<p>{records.length} enregistrements · servis par les contrôleurs de domaine ; les postes du domaine y inscrivent leur adresse (mises à jour dynamiques).</p>
	</div>
	<div class="row">
		{#if zones.length > 1}
			<select class="inp zone" bind:value={zone} onchange={loadRecords} aria-label="Zone">
				{#each zones as z (z.name)}<option value={z.name}>{z.name}</option>{/each}
			</select>
		{/if}
		{#if canWrite && zone}<button type="button" class="btnp" onclick={openCreate}>+ Enregistrement</button>{/if}
	</div>
</div>

{#if notReady}
	<div class="alert info">Le domaine n’est pas encore installé. Rendez-vous sur <a href="/controllers">Contrôleurs de domaine</a> pour créer le domaine.</div>
{/if}
{#if error}<div class="alert error" style="margin-top: 12px">{error}</div>{/if}

{#if loaded && zone}
	<div class="row tools">
		<div class="pills" role="tablist">
			{#each pills as [k, label] (k)}
				<button type="button" role="tab" aria-selected={origin === k} class="pill" class:on={origin === k} onclick={() => (origin = k)}>{label} · {counts[k]}</button>
			{/each}
		</div>
		<input class="inp search" type="search" placeholder="Rechercher un nom, une valeur, un type…" bind:value={query} aria-label="Rechercher" />
	</div>
	<section class="card" style="overflow-x: auto">
		<table class="t">
			<thead><tr><th>Nom</th><th>Type</th><th>Valeur</th><th class="hide-m">TTL</th><th>Origine</th><th></th></tr></thead>
			<tbody>
				{#each shown as r (r.id)}
					{@const [label, cls] = labels[r.origin]}
					<tr>
						<td class="mono small">{r.name}</td>
						<td><span class="chip mono">{r.type}</span></td>
						<td class="mono small val">{r.value}</td>
						<td class="hide-m muted small">{r.ttl} s</td>
						<td><span class="chip {cls}">{label}</span></td>
						<td style="text-align: right">
							{#if canWrite && r.origin !== 'samba' && r.type !== 'SOA' && r.type !== 'NS'}
								<button type="button" class="btn sm danger" onclick={() => remove(r)}>Supprimer</button>
							{/if}
						</td>
					</tr>
				{:else}
					<tr><td colspan="6" class="muted">Aucun enregistrement ne correspond.</td></tr>
				{/each}
			</tbody>
		</table>
	</section>
	<p class="muted small">Les enregistrements « Samba » (contrôleurs, services Kerberos et LDAP) sont gérés par les contrôleurs et protégés.</p>
{/if}

{#if creating}
	<Modal title="Nouvel enregistrement DNS" onclose={() => (creating = false)}>
		<form class="stack" onsubmit={create}>
			<label class="field">Nom<input class="inp mono" bind:value={nName} placeholder="srv-web-01" autocomplete="off" /></label>
			<div class="muted small mono">{nName.trim() ? fqdn(nName.trim()) : '….' + zone}</div>
			<label class="field">Type
				<select class="inp" bind:value={nType}>
					{#each types as t (t)}<option value={t}>{t}</option>{/each}
				</select>
			</label>
			<label class="field">Valeur<input class="inp mono" bind:value={nValue} placeholder={hints[nType][0]} autocomplete="off" /></label>
			<div class="muted small">{hints[nType][1]}</div>
			<label class="field">TTL (secondes)<input class="inp" type="number" min="0" max="604800" bind:value={nTTL} placeholder="900" /></label>
			{#if nError}<div class="alert error">{nError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (creating = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={nBusy}>Ajouter</button>
			</div>
		</form>
	</Modal>
{/if}

<style>
	.tools { margin: 18px 0 14px; justify-content: space-between; }
	.pills { display: flex; flex-wrap: wrap; gap: 6px; }
	.pill { font: inherit; font-size: 13px; border: 1px solid var(--border); background: var(--surface); border-radius: 999px; padding: 5px 12px; cursor: pointer; color: var(--text); }
	.pill.on { background: var(--accent-bg); border-color: #c7d2fe; color: var(--link); font-weight: 600; }
	.search { flex: 1 1 240px; max-width: 360px; }
	.val { word-break: break-all; max-width: 420px; }
	.zone { width: auto; min-width: 200px; }
</style>
