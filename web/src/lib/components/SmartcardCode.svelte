<script lang="ts">
	// A one-time enrollment code and the libreds-cli command that uses it.
	import type { SmartcardEnrollment } from '#lib/api.ts';
	import { formatDate } from '#lib/i18n.ts';

	let { enrollment, windowsLink = '' }: { enrollment: SmartcardEnrollment; windowsLink?: string } = $props();

	const origin = typeof window === 'undefined' ? '' : window.location.origin;
	const command = $derived(`libreds-cli smartcard enroll --url ${origin}`);
	let copied = $state('');
	async function copy(what: string, text: string) {
		await navigator.clipboard.writeText(text);
		copied = what;
	}
</script>

<div class="stack" style="gap: 10px">
	<p style="margin: 0">
		{enrollment.renewal ? 'Renouvellement' : 'Enrôlement'} de la carte de <b>{enrollment.login}</b> : code valable jusqu’à
		{formatDate(enrollment.expires_at)}, utilisable une fois. Il ne sera plus affiché.
	</p>
	<div class="code-row">
		<code class="otp">{enrollment.code}</code>
		<button type="button" class="btn sm" onclick={() => copy('code', enrollment.code)}>{copied === 'code' ? 'Copié' : 'Copier'}</button>
	</div>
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
</div>

<style>
	.code-row { display: flex; gap: 8px; align-items: center; }
	.code-row code { flex: 1; min-width: 0; background: #f9fafb; border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; font-size: 13px; overflow-wrap: anywhere; }
	.code-row code.otp { font-size: 20px; letter-spacing: .08em; text-align: center; font-family: var(--mono, monospace); }
</style>
