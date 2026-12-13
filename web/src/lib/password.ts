// Client-side mirror of the server password policy, for live feedback.
// The server remains the authority (internal/auth/password.go).
export function passwordProblems(pwd: string, username: string, min = 12): string[] {
	const out: string[] = [];
	if ([...pwd].length < min) out.push('too_short');
	if (!/\p{Lu}/u.test(pwd)) out.push('no_upper');
	if (!/\p{Ll}/u.test(pwd)) out.push('no_lower');
	if (!/\p{Nd}/u.test(pwd)) out.push('no_digit');
	if (!/[^\p{L}\p{Nd}]/u.test(pwd)) out.push('no_special');
	if (username.length >= 3 && pwd.toLowerCase().includes(username.toLowerCase())) out.push('contains_username');
	return out;
}
