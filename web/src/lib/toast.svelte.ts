// Short confirmation messages shown at the bottom of the screen.
export const toasts = $state<{ id: number; text: string }[]>([]);
let next = 0;

export function toast(text: string, ms = 5000) {
	const id = ++next;
	toasts.push({ id, text });
	if (toasts.length > 3) toasts.splice(0, toasts.length - 3);
	setTimeout(() => {
		const i = toasts.findIndex((t) => t.id === id);
		if (i >= 0) toasts.splice(i, 1);
	}, ms);
}
