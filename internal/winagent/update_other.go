//go:build !windows

package winagent

// startDetached is unavailable outside Windows.
func startDetached(string, ...string) error { return errNotWindows }
