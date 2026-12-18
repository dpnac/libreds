package auth

import "time"

// Limits on guessing a second factor. A wrong code counts against the
// account (not the session, not the password counter): a pending sign-in
// ends after MFASessionTries wrong codes in a row, and every MaxFailures
// wrong codes lock the account, longer each time.
const (
	MFASessionTries = 5
	// MFAMaxFailures and MFALockoutBase are the limits of the single
	// sign-on, where the console's configuration does not apply.
	MFAMaxFailures = 10
	MFALockoutBase = 15 * time.Minute
	mfaMaxLockout  = 24 * time.Hour
)

// MFALockout returns how long an account is locked after its failures-th
// wrong code in a row, or 0: base after max failures, doubled at each
// further max, at most a day.
func MFALockout(failures, maxFailures int, base time.Duration) time.Duration {
	if maxFailures < 1 || failures < maxFailures || failures%maxFailures != 0 {
		return 0
	}
	d := base
	for i := 1; i < failures/maxFailures && d < mfaMaxLockout; i++ {
		d *= 2
	}
	return min(d, mfaMaxLockout)
}

// MFAEndsSession tells whether the failures-th wrong code in a row ends
// the pending sign-in.
func MFAEndsSession(failures int) bool {
	return failures > 0 && failures%MFASessionTries == 0
}
