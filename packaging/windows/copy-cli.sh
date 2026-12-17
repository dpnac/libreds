#!/bin/sh
# Copies libreds-cli for Windows amd64, just built by goreleaser, next to
# the agent's MSI: shipped in the libreds package, offered in Mon espace.
# Usage: copy-cli.sh EXE OS ARCH (other systems are ignored).
set -eu
[ "$2" = windows ] && [ "$3" = amd64 ] || exit 0
mkdir -p dist/windows
cp "$1" dist/windows/libreds-cli-windows-amd64.exe
