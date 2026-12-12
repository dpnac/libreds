<script lang="ts">
	let { codes, username }: { codes: string[]; username: string } = $props();
	let copied = $state(false);

	function text(): string {
		return `Codes de secours LibreDS — ${username}\nChaque code ne fonctionne qu'une fois.\n\n${codes.join('\n')}\n`;
	}

	function download() {
		const url = URL.createObjectURL(new Blob([text()], { type: 'text/plain' }));
		const a = document.createElement('a');
		a.href = url;
		a.download = `libreds-codes-secours-${username}.txt`;
		a.click();
		URL.revokeObjectURL(url);
	}

	async function copy() {
		await navigator.clipboard.writeText(text());
		copied = true;
		setTimeout(() => (copied = false), 2000);
	}
</script>

<div class="stack">
	<div class="alert warn">
		Ces codes ne seront plus affichés. Conservez-les en lieu sûr : chacun permet une connexion si vous perdez votre application d’authentification.
	</div>
	<ol class="codes">
		{#each codes as c (c)}<li><code>{c}</code></li>{/each}
	</ol>
	<div class="row">
		<button type="button" class="btn" onclick={download}>Télécharger (.txt)</button>
		<button type="button" class="btn" onclick={copy}>{copied ? 'Copié' : 'Copier'}</button>
	</div>
</div>

<style>
	.codes { margin: 0; padding: 14px 14px 14px 36px; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 6px 24px; background: #f9fafb; border: 1px solid var(--line); border-radius: 10px; font-size: 14px; }
</style>
