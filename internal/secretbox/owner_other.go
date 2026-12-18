//go:build !unix

package secretbox

import "io/fs"

// checkOwner is a no-op where file ownership is not a uid.
func checkOwner(string, fs.FileInfo) error { return nil }
