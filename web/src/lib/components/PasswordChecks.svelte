<script lang="ts">
	import { passwordRules } from '#lib/i18n.ts';
	import { passwordProblems } from '#lib/password.ts';

	let { password, username = '' }: { password: string; username?: string } = $props();
	const problems = $derived(passwordProblems(password, username));
</script>

<ul class="checks" aria-label="Règles du mot de passe">
	{#each passwordRules as r (r.key)}
		{@const ok = password.length > 0 && !problems.includes(r.key)}
		<li class:ok>{ok ? '✓' : '○'} {r.label}</li>
	{/each}
</ul>

<style>
	.checks { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 2px 10px; font-size: 12px; color: var(--muted); }
	.ok { color: var(--ok); }
</style>
