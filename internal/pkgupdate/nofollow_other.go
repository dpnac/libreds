//go:build !unix

package pkgupdate

// openNoFollow: the updater runs on Debian only; the package is built
// elsewhere for its types (dcproto).
const openNoFollow = 0
