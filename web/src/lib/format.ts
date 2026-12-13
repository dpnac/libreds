import type { Account } from './api.ts';

// Two-letter avatar initials from the display name (or the username).
export function initials(a: Pick<Account, 'display_name' | 'username'>): string {
	const parts = (a.display_name || a.username).split(/[\s._-]+/).filter(Boolean);
	const letters = parts.length > 1 ? parts[0][0] + parts[1][0] : parts[0].slice(0, 2);
	return letters.toUpperCase();
}

// A SHA-256 fingerprint in groups of four, easier to compare by eye.
export function fingerprint(hex: string): string {
	return (hex.toUpperCase().match(/.{1,4}/g) ?? []).join(' ');
}
