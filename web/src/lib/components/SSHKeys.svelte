<script lang="ts">
	// SSH public keys of an account (user detail and Mon espace): the Linux
	// servers' agents write them where sshd reads them; who may log in on a
	// server stays decided by the access rules (HBAC).
	import { api, type SSHKey } from '#lib/api.ts';
	import { dirErrorText, parseAliases } from '#lib/directory.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import Modal from '#lib/components/Modal.svelte';

	let {
		base,
		canWrite = false,
		canAdd = canWrite,
		empty = 'Aucune.',
		intro = ''
	}: {
		// API path of the keys: /users/{id}/ssh-keys or /account/ssh-keys.
		base: string;
		canWrite?: boolean;
		canAdd?: boolean;
		empty?: string;
		// intro: a page section (Mon espace) with a heading and this text.
		intro?: string;
	} = $props();

	let keys = $state<SSHKey[]>([]);
	let error = $state('');
	// Form: a new key (editing null) or a key changed (name, addresses).
	let open = $state(false);
	let editing = $state<SSHKey | null>(null);
	let fKey = $state('');
	let fComment = $state('');
	let fFrom = $state('');
	let fError = $state('');
	let busy = $state(false);

	async function load(path: string) {
		try {
			keys = (await api<{ ssh_keys: SSHKey[] | null }>('GET', path)).ssh_keys ?? [];
			error = '';
		} catch (err) {
			keys = [];
			error = dirErrorText(err);
		}
	}
	$effect(() => {
		load(base);
	});

	function openNew() {
		editing = null;
		fKey = fComment = fFrom = fError = '';
		open = true;
	}
	function openEdit(k: SSHKey) {
		editing = k;
		fKey = '';
		fComment = k.comment;
		fFrom = (k.from ?? []).join('\n');
		fError = '';
		open = true;
	}
	async function save(e: SubmitEvent) {
		e.preventDefault();
		fError = '';
		busy = true;
		const from = parseAliases(fFrom);
		try {
			if (editing) {
				await api('PATCH', `${base}/${editing.id}`, { comment: fComment.trim(), from });
				toast('Clé modifiée');
			} else {
				const k = await api<SSHKey>('POST', base, { public_key: fKey.trim(), comment: fComment.trim(), from });
				toast(`Clé ajoutée : ${k.fingerprint}`);
			}
			open = false;
			await load(base);
		} catch (err) {
			fError = dirErrorText(err, { from });
		} finally {
			busy = false;
		}
	}
	async function remove(k: SSHKey) {
		if (!window.confirm(`Retirer la clé « ${k.comment || k.fingerprint} » ? Elle ne permettra plus de se connecter aux serveurs (sous une minute).`)) return;
		try {
			await api('DELETE', `${base}/${k.id}`);
			toast('Clé retirée');
		} catch (err) {
			error = dirErrorText(err);
		}
		await load(base);
	}
	const typeLabel = (k: SSHKey) => {
		const t = k.type.replace(/^ssh-/, '').replace(/^sk-ssh-/, 'sk-').replace(/@openssh\.com$/, '').replace('ecdsa-sha2-nistp', 'ECDSA P-');
		return k.type === 'ssh-rsa' ? `RSA ${k.bits}` : t;
	};
	const day = (iso: string) => new Date(iso).toLocaleDateString('fr-FR');
</script>

<div class="stack" style="gap: 8px">
	<div class="row" style="justify-content: space-between; flex-wrap: nowrap; align-items: flex-start">
		{#if intro}
			<div>
				<h2>Clés SSH</h2>
				<p class="muted small" style="margin: 2px 0 0">{intro}</p>
			</div>
		{:else}
			<b class="small">Clés SSH</b>
		{/if}
		{#if canAdd}<button type="button" class="btn sm" onclick={openNew}>Ajouter</button>{/if}
	</div>
	{#each keys as k (k.id)}
		<div class="key">
			<div class="key-main">
				<div>
					<b>{k.comment || 'Clé sans nom'}</b> <span class="muted small">{typeLabel(k)}</span>
					{#if k.suspended}<span class="chip warn" title="Compte désactivé : la clé n’est plus envoyée aux serveurs">Suspendue</span>{/if}
				</div>
				<div class="mono muted small fp">{k.fingerprint}</div>
				<div class="muted small">
					{#if k.from?.length}depuis <span class="mono">{k.from.join(', ')}</span>{:else}depuis toute adresse{/if}
					· ajoutée le {day(k.created_at) + (k.created_by ? ' par ' + k.created_by : '')}
				</div>
			</div>
			{#if canWrite}
				<div class="row" style="gap: 6px">
					<button type="button" class="lnk" onclick={() => openEdit(k)}>Modifier</button>
					<button type="button" class="lnk danger-t" onclick={() => remove(k)}>Retirer</button>
				</div>
			{/if}
		</div>
	{:else}
		<span class="muted small">{empty}</span>
	{/each}
	{#if error}<div class="alert error">{error}</div>{/if}
</div>

{#if open}
	<Modal title={editing ? 'Modifier la clé SSH' : 'Ajouter une clé SSH'} onclose={() => (open = false)}>
		<form class="stack" onsubmit={save}>
			{#if editing}
				<div class="small"><span class="muted">Clé</span> <span class="mono">{typeLabel(editing)} · {editing.fingerprint}</span></div>
			{:else}
				<label class="field">Clé publique
					<textarea class="inp mono" rows="4" bind:value={fKey} required spellcheck="false" autocomplete="off"
						placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… agent@build-01"></textarea>
				</label>
				<p class="muted small" style="margin: 0">
					Le contenu du fichier <span class="mono">.pub</span> (par exemple <span class="mono">~/.ssh/id_ed25519.pub</span>) : jamais la clé privée.
					Types acceptés : ed25519 (<span class="mono">ssh-keygen -t ed25519</span>), ECDSA, clés FIDO (<span class="mono">sk-…</span>), RSA de 2048 bits ou plus ; pas encore les clés post-quantiques (<span class="mono">ssh-mldsa…</span>).
				</p>
			{/if}
			<label class="field">Nom de la clé<input class="inp" bind:value={fComment} maxlength="100" placeholder={editing ? '' : 'Vide : le commentaire de la clé'} /></label>
			<label class="field">Adresses autorisées
				<textarea class="inp mono" rows="2" bind:value={fFrom} spellcheck="false" autocomplete="off" placeholder="192.0.2.10&#10;198.51.100.0/24"></textarea>
			</label>
			<p class="muted small" style="margin: 0">
				Une par ligne : adresse, réseau (CIDR) ou nom d’hôte (<span class="mono">*.entreprise.lan</span>), <span class="mono">!</span> pour exclure.
				Vide : depuis toute adresse. Conseillé pour un agent ou un automate qui se connecte toujours depuis la même machine.
			</p>
			{#if fError}<div class="alert error">{fError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (open = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={busy}>{editing ? 'Enregistrer' : 'Ajouter'}</button>
			</div>
		</form>
	</Modal>
{/if}

<style>
	.key { display: flex; gap: 10px; align-items: center; justify-content: space-between; border: 1px solid var(--line); border-radius: 8px; padding: 8px 10px; flex-wrap: wrap; }
	.key-main { min-width: 0; flex: 1 1 220px; }
	.fp { overflow-wrap: anywhere; }
	.danger-t { color: var(--danger); }
</style>
