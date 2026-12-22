//go:build unix

package pkgupdate

import "syscall"

// openNoFollow opens the request without following a link, nor waiting on
// a FIFO.
const openNoFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
