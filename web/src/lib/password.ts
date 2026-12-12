// Client-side mirror of the server password policy, for live feedback.
// The server remains the authority.
export function passwordProblems(pwd: string, username: string, min = 12): string[] {
	const out: string[] = [];
	if ([...pwd].length < min) out.push('too_short');
	if (!/\p{L}/u.test(pwd)) out.push('no_letter');
	if (!/\p{Nd}/u.test(pwd)) out.push('no_digit');
	if (username.length >= 3 && pwd.toLowerCase().includes(username.toLowerCase())) out.push('contains_username');
	return out;
}
