//go:build !((linux || darwin) && (amd64 || arm64))

// Package p11 drives a token through a PKCS#11 module; on this platform
// tokens go through the system's own middleware instead.
package p11

import "errors"

// ErrUnsupported is returned on platforms without PKCS#11 support here.
var ErrUnsupported = errors.New("PKCS#11 n'est pas pris en charge sur ce système")
