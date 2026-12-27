<script lang="ts">
	// Mon espace: the user's passkeys (add with a name, rename, remove).
	// Passkeys work only at the SSO address: elsewhere, the page says
	// where to go.
	import { onMount } from 'svelte';
	import { api, ApiError, type Passkey } from '#lib/api.ts';
	import { errorMessage, formatDate } from '#lib/i18n.ts';
	import { cancelled, passkeysSupported, registerPasskey } from '#lib/webauthn.ts';
	import CurrentCode from '#lib/components/CurrentCode.svelte';
	import Modal from '#lib/components/Modal.svelte';

	let { onchange }: { onchange?: () => void } = $props();

	let data = $state<{ passkeys: Passkey[]; enabled: boolean; origin?: string }>({ passkeys: [], enabled: false });
	let error = $state('');
	let busy = $state(false);
	let adding = $state(false);
	let name = $state('');
	// A session opened without a strong method asks for a code of the
	// authenticator app first.
	let needCode = $state(false);
	let renaming = $state<Passkey | null>(null);
	let newName = $state('');
	let removing = $state<Passkey | null>(null);

	async function load() {
		data = await api<{ passkeys: Passkey[]; enabled: boolean; origin?: string }>('GET', '/account/passkeys').catch(() => ({
			passkeys: [],
			enabled: false
		}));
	}
	onMount(load);

	const here = $derived(!data.origin || (typeof window !== 'undefined' && data.origin === window.location.origin));
	const supported = passkeysSupported();

	async function create(code = '') {
		error = '';
		busy = true;
		try {
			await registerPasskey(name.trim() || 'Passkey', code);
			adding = needCode = false;
			name = '';
			await load();
			onchange?.();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'invalid_current_code' && !code) {
				needCode = true;
				return;
			}
			if (cancelled(e)) {
				needCode = false;
				return;
			}
			if (code) throw e;
			error = errorMessage(e);
		} finally {
			busy = false;
		}
	}
	function submit(e: SubmitEvent) {
		e.preventDefault();
		create();
	}
	async function rename(e: SubmitEvent) {
		e.preventDefault();
		if (!renaming) return;
		try {
			await api('PATCH', `/account/passkeys/${renaming.id}`, { name: newName.trim() });
			renaming = null;
			await load();
		} catch (err) {
			error = errorMessage(err);
			renaming = null;
		}
	}
	async function remove() {
		if (!removing) return;
		try {
			await api('DELETE', `/account/passkeys/${removing.id}`);
			error = '';
		} catch (err) {
			error = errorMessage(err);
		}
		removing = null;
		await load();
		onchange?.();
	}
</script>

{#if data.enabled || data.passkeys.length}
	<section class="card pad stack wide" aria-label="Passkeys" id="passkeys">
		<div class="row" style="justify-content: space-between">
			<h2>Passkeys</h2>
			{#if data.enabled && here && supported && !adding}
				<button type="button" class="btn sm" onclick={() => ((adding = true), (error = ''))}>Ajouter une passkey</button>
			{/if}
		</div>
		<p class="muted small" style="margin: 0">
			Une passkey vous connecte sans mot de passe ni code : votre ordinateur, votre téléphone ou une clé de sécurité la
			déverrouille par empreinte, visage ou code PIN. Elle sert aussi de double authentification.
		</p>
		{#if data.enabled && !here && data.origin}
			<div class="alert info">
				Les passkeys fonctionnent seulement sur <a href={data.origin + '/compte#passkeys'}>{data.origin}</a> : ouvrez Mon espace à
				cette adresse pour en ajouter une.
			</div>
		{:else if data.enabled && !supported}
			<div class="alert info">Ce navigateur ne gère pas les passkeys.</div>
		{/if}
		{#if adding}
			<form class="row" style="align-items: flex-end" onsubmit={submit}>
				<label class="field" style="flex: 1 1 220px"
					>Nom<input class="inp" bind:value={name} maxlength="64" placeholder="ex. Ordinateur portable, Téléphone, Clé de sécurité" /></label
				>
				<button type="submit" class="btnp" disabled={busy} aria-busy={busy}>Créer</button>
				<button type="button" class="btn" onclick={() => (adding = false)}>Annuler</button>
			</form>
		{/if}
		{#if error}<div class="alert error" role="alert">{error}</div>{/if}
		{#each data.passkeys as p (p.id)}
			<div class="item">
				<div>
					<b>{p.name}</b>
					{#if p.synced}<span class="chip" style="margin-left: 6px" title="Copiée entre vos appareils (gestionnaire de mots de passe, compte du téléphone)">synchronisée</span>{/if}
					{#if !p.usable}<span class="chip warn" style="margin-left: 6px" title="Créée pour {p.rp_id}">autre adresse</span>{/if}
					<div class="muted small">
						Ajoutée le {formatDate(p.created_at)} · {p.last_used_at ? `dernière utilisation le ${formatDate(p.last_used_at)}` : 'jamais utilisée'}
					</div>
				</div>
				<button type="button" class="btn sm" onclick={() => ((renaming = p), (newName = p.name))}>Renommer</button>
				<button type="button" class="btn sm danger" onclick={() => (removing = p)}>Retirer</button>
			</div>
		{:else}
			{#if data.enabled}<p class="muted small" style="margin: 0">Aucune passkey.</p>{/if}
		{/each}
	</section>
{/if}

{#if needCode}
	<Modal title="Ajouter une passkey" onclose={() => (needCode = false)}>
		<p class="muted small" style="margin: 0">Confirmez d’abord avec un code de votre application d’authentification ou un code de secours.</p>
		<CurrentCode action="Continuer" onsubmit={(c) => create(c)} oncancel={() => (needCode = false)} />
	</Modal>
{/if}
{#if renaming}
	<Modal title="Renommer la passkey" onclose={() => (renaming = null)}>
		<form class="stack" onsubmit={rename}>
			<label class="field">Nom<input class="inp" bind:value={newName} maxlength="64" required /></label>
			<div class="row">
				<button type="submit" class="btnp" disabled={!newName.trim()}>Enregistrer</button>
				<button type="button" class="btn" onclick={() => (renaming = null)}>Annuler</button>
			</div>
		</form>
	</Modal>
{/if}
{#if removing}
	<Modal title="Retirer la passkey" onclose={() => (removing = null)}>
		<p style="margin: 0">
			La passkey <b>{removing.name}</b> ne permettra plus de vous connecter. Pensez aussi à la supprimer de l’appareil ou du
			gestionnaire de mots de passe.
		</p>
		<div class="row">
			<button type="button" class="btn danger" onclick={remove}>Retirer</button>
			<button type="button" class="btn" onclick={() => (removing = null)}>Annuler</button>
		</div>
	</Modal>
{/if}

<style>
	.item { display: flex; align-items: center; gap: 12px; padding: 10px 0; border-top: 1px solid var(--line); flex-wrap: wrap; }
	.item > div { flex: 1 1 200px; }
</style>
