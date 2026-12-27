<script lang="ts">
	// A user's passkeys and temporary access pass in the user detail: remove
	// a passkey (lost device), give a pass (code shown once) or take it back.
	import { api, type DirUser, type Passkey, type SSOStatus, type TemporaryAccessPass } from '#lib/api.ts';
	import { errorMessage, formatDate, relative } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import Modal from '#lib/components/Modal.svelte';

	let { user, onchange }: { user: DirUser; onchange?: () => void } = $props();

	let passkeys = $state<Passkey[]>([]);
	let pass = $state<TemporaryAccessPass | null>(null);
	let error = $state('');
	let removing = $state<Passkey | null>(null);
	let giving = $state(false);
	let hours = $state(1);
	let later = $state(false);
	let startsAt = $state('');
	let created = $state<TemporaryAccessPass | null>(null);
	let copied = $state(false);
	let signInURL = $state('');

	const canWrite = $derived(can('users.mfa'));
	// Accounts that never get a pass (the server refuses them too).
	const eligible = $derived(user.enabled && !user.builtin && !user.service_account && !user.shared_mailbox);

	async function load(id: string) {
		try {
			passkeys = (await api<{ passkeys: Passkey[] }>('GET', `/users/${id}/passkeys`)).passkeys ?? [];
			pass = (await api<{ pass: TemporaryAccessPass | null }>('GET', `/users/${id}/temporary-access-pass`)).pass;
			error = '';
		} catch (err) {
			error = errorMessage(err);
		}
	}
	$effect(() => {
		load(user.id);
	});
	$effect(() => {
		api<SSOStatus>('GET', '/sign-in')
			.then((s) => (signInURL = (s.passkey_origin || window.location.origin) + '/connexion'))
			.catch(() => (signInURL = window.location.origin + '/connexion'));
	});

	async function removePasskey() {
		if (!removing) return;
		try {
			await api('DELETE', `/users/${user.id}/passkeys/${removing.id}`);
			toast('Passkey retirée');
		} catch (err) {
			error = errorMessage(err);
		}
		removing = null;
		await load(user.id);
		onchange?.();
	}

	async function give(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		try {
			const body: { hours: number; starts_at?: string } = { hours };
			if (later && startsAt) body.starts_at = new Date(startsAt).toISOString();
			created = await api<TemporaryAccessPass>('POST', `/users/${user.id}/temporary-access-pass`, body);
			copied = false;
			giving = false;
			await load(user.id);
		} catch (err) {
			error = errorMessage(err);
			giving = false;
		}
	}
	async function revoke() {
		try {
			await api('DELETE', `/users/${user.id}/temporary-access-pass`);
			toast('Passe d’accès retiré');
		} catch (err) {
			error = errorMessage(err);
		}
		await load(user.id);
	}
	async function copy() {
		if (!created?.code) return;
		await navigator.clipboard.writeText(created.code);
		copied = true;
	}
	function openGive() {
		hours = 1;
		later = false;
		const d = new Date(Date.now() + 24 * 3600 * 1000);
		d.setHours(8, 0, 0, 0);
		startsAt = new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
		giving = true;
	}
</script>

<div class="stack" style="gap: 8px">
	<div class="small">
		<b>Passkeys</b>
		{#if !passkeys.length}<span class="muted"> · aucune</span>{/if}
	</div>
	{#each passkeys as p (p.id)}
		<div class="pk small">
			<div>
				<span>{p.name}</span>
				{#if p.synced}<span class="chip">synchronisée</span>{/if}
				{#if !p.usable}<span class="chip warn" title="Créée pour {p.rp_id}">autre adresse</span>{/if}
				<div class="muted">ajoutée {relative(p.created_at)} · {p.last_used_at ? `utilisée ${relative(p.last_used_at)}` : 'jamais utilisée'}</div>
			</div>
			{#if canWrite}<button type="button" class="lnk danger-t" onclick={() => (removing = p)}>Retirer</button>{/if}
		</div>
	{/each}

	<div class="small"><b>Passe d’accès temporaire</b></div>
	{#if pass}
		<div class="row small" style="gap: 8px">
			<span class="chip {pass.active ? 'ok' : ''}">{pass.active ? 'Valable' : 'Programmé'}</span>
			<span class="muted"
				>{pass.active ? '' : `à partir du ${formatDate(pass.starts_at)}, `}jusqu’au {formatDate(pass.expires_at)} · créé par {pass.created_by}</span
			>
			{#if canWrite}<button type="button" class="lnk danger-t" onclick={revoke}>Retirer</button>{/if}
		</div>
	{:else}
		<span class="muted small">
			Aucun. Un passe d’accès permet d’enregistrer une passkey ou une application d’authentification sans mot de passe (arrivée,
			appareil perdu).
		</span>
	{/if}
	{#if canWrite && eligible}
		<div class="row"><button type="button" class="btn sm" onclick={openGive}>{pass ? 'Remplacer le passe d’accès' : 'Créer un passe d’accès'}</button></div>
	{/if}
	{#if error}<div class="alert error" role="alert">{error}</div>{/if}
</div>

{#if removing}
	<Modal title="Retirer la passkey" onclose={() => (removing = null)}>
		<p style="margin: 0">
			La passkey <b>{removing.name}</b> de <b>{user.login}</b> ne permettra plus de se connecter (appareil perdu ou remplacé).
		</p>
		<div class="row">
			<button type="button" class="btn danger" onclick={removePasskey}>Retirer</button>
			<button type="button" class="btn" onclick={() => (removing = null)}>Annuler</button>
		</div>
	</Modal>
{/if}

{#if giving}
	<Modal title="Passe d’accès temporaire" onclose={() => (giving = false)}>
		<form class="stack" onsubmit={give}>
			<p class="muted small" style="margin: 0">
				Un code à usage unique pour <b>{user.login}</b> : avec lui, la personne se connecte sans mot de passe et peut seulement
				enregistrer une passkey ou une application d’authentification.{#if pass} Le passe actuel sera remplacé.{/if}
			</p>
			<label class="field"
				>Durée de validité
				<select class="inp" bind:value={hours}>
					{#each [1, 2, 3, 4, 5, 6, 7, 8] as h (h)}<option value={h}>{h} heure{h > 1 ? 's' : ''}</option>{/each}
				</select>
			</label>
			<label class="row small"><input type="checkbox" bind:checked={later} /> Valable à partir d’une date (jour d’arrivée)</label>
			{#if later}
				<label class="field">Début<input class="inp" type="datetime-local" bind:value={startsAt} required /></label>
			{/if}
			<div class="row">
				<button type="submit" class="btnp">Créer le passe</button>
				<button type="button" class="btn" onclick={() => (giving = false)}>Annuler</button>
			</div>
		</form>
	</Modal>
{/if}

{#if created}
	<Modal title="Passe d’accès temporaire" onclose={() => (created = null)}>
		<div class="stack" style="gap: 10px">
			<p style="margin: 0">
				Passe de <b>{created.login}</b>, valable {created.active ? '' : `à partir du ${formatDate(created.starts_at)} `}jusqu’au
				{formatDate(created.expires_at)}, utilisable une fois. Il ne sera plus affiché : transmettez-le par un moyen sûr.
			</p>
			<div class="row" style="gap: 10px">
				<code class="otp">{created.code}</code>
				<button type="button" class="btn sm" onclick={copy}>{copied ? 'Copié' : 'Copier'}</button>
			</div>
			<p class="small" style="margin: 0">
				Sur <a href={signInURL}>{signInURL}</a>, choisir « J’ai un passe d’accès temporaire », puis saisir l’identifiant
				<b class="mono">{created.login}</b> et ce code.
			</p>
			<div class="row"><button type="button" class="btnp" onclick={() => (created = null)}>Terminé</button></div>
		</div>
	</Modal>
{/if}

<style>
	.pk { display: flex; gap: 10px; align-items: flex-start; }
	.pk > div { flex: 1 1 auto; min-width: 0; }
	.pk .chip { margin-left: 4px; }
	.otp { font-size: 20px; letter-spacing: 0.08em; background: #f9fafb; border: 1px solid var(--line); border-radius: 8px; padding: 8px 12px; }
</style>
