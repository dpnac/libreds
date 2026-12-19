<script lang="ts">
	// A one-time enrollment code and the libreds-cli command that uses it:
	// for a card, or for a certificate file (.p12) when files are allowed
	// (kind is the renewed card's).
	import type { Smartcard, SmartcardEnrollment } from '#lib/api.ts';
	import { formatDate } from '#lib/i18n.ts';

	let {
		enrollment,
		windowsLink = '',
		kind = undefined,
		files = false
	}: { enrollment: SmartcardEnrollment; windowsLink?: string; kind?: Smartcard['card_kind']; files?: boolean } = $props();

	const origin = typeof window === 'undefined' ? '' : window.location.origin;
	const command = $derived(`libreds-cli smartcard enroll --url ${origin}`);
	const fileCommand = $derived(`${command} --file certificat.p12${kind === 'file' ? ' --force' : ''}`);
	const isFile = $derived(kind === 'file');
	const showCard = $derived(!isFile);
	const showFile = $derived(isFile || (files && !enrollment.renewal));
	let copied = $state('');
	async function copy(what: string, text: string) {
		await navigator.clipboard.writeText(text);
		copied = what;
	}
</script>

<div class="stack" style="gap: 10px">
	<p style="margin: 0">
		{enrollment.renewal ? 'Renouvellement' : 'Enrôlement'} {isFile ? 'du fichier de certificat' : 'de la carte'} de <b>{enrollment.login}</b> : code
		valable jusqu’à {formatDate(enrollment.expires_at)}, utilisable une fois. Il ne sera plus affiché.
	</p>
	<div class="code-row">
		<code class="otp">{enrollment.code}</code>
		<button type="button" class="btn sm" onclick={() => copy('code', enrollment.code)}>{copied === 'code' ? 'Copié' : 'Copier'}</button>
	</div>
	{#if showCard}
		<p class="small" style="margin: 0">
			Insérez la carte ou la clé PIV dans le poste, puis lancez (paquet <code>libreds-cli</code> sous Linux, avec le service
			<code>pcscd</code>{#if windowsLink}, ou <a href={windowsLink}>libreds-cli.exe</a> sous Windows{/if}) :
		</p>
		<div class="code-row">
			<code class="mono">{command}</code>
			<button type="button" class="btn sm" onclick={() => copy('cmd', command)}>{copied === 'cmd' ? 'Copié' : 'Copier'}</button>
		</div>
		<p class="muted small" style="margin: 0">
			La clé est générée sur la carte et n’en sort jamais. {enrollment.renewal
				? 'Le code PIN actuel est demandé ; il reste inchangé.'
				: 'Le code PIN (6 à 8 caractères) est choisi sur le poste et n’est jamais transmis ; le PUK et la clé de gestion sont remplacés par des valeurs aléatoires conservées chiffrées par LibreDS.'}
		</p>
	{/if}
	{#if showFile}
		<p class="small" style="margin: 0">
			{#if showCard}Ou, pour un <b>fichier de certificat .p12</b> sur une clé USB de stockage (connexion SSO, Wi-Fi / VPN, signature des
				e-mails ; pas d’ouverture de session), lancez dans le dossier de la clé USB :{:else}Branchez la clé USB de stockage, puis lancez dans
				son dossier{#if windowsLink}{' '}(<a href={windowsLink}>libreds-cli.exe</a> sous Windows){/if} :{/if}
		</p>
		<div class="code-row">
			<code class="mono">{fileCommand}</code>
			<button type="button" class="btn sm" onclick={() => copy('file', fileCommand)}>{copied === 'file' ? 'Copié' : 'Copier'}</button>
		</div>
		<p class="muted small" style="margin: 0">
			La clé est générée sur le poste et écrite dans le fichier, protégé par un mot de passe de 12 caractères au moins choisi sur le poste.
			Le fichier peut être copié : gardez la clé USB en lieu sûr{#if isFile}{' '};&#32;l’ancien fichier cesse de fonctionner{/if}.
		</p>
	{/if}
</div>

<style>
	.code-row { display: flex; gap: 8px; align-items: center; }
	.code-row code { flex: 1; min-width: 0; background: #f9fafb; border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; font-size: 13px; overflow-wrap: anywhere; }
	.code-row code.otp { font-size: 20px; letter-spacing: .08em; text-align: center; font-family: var(--mono, monospace); }
</style>
