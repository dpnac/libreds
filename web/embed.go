// Package web embeds the built console (SvelteKit, adapter-static).
// Run `make web` before `go build` to include it; without a build the
// server shows a placeholder page.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:build
var files embed.FS

// FS returns the console files, with index.html at the root.
func FS() fs.FS {
	sub, err := fs.Sub(files, "build")
	if err != nil {
		panic(err) // "build" is a constant, valid path
	}
	return sub
}
