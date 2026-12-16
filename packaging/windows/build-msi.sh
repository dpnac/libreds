#!/bin/sh
# Builds the MSI of the Windows agent with wixl (msitools), from the
# executable goreleaser just built. Usage: build-msi.sh EXE VERSION
# Output: dist/windows/libreds-agent-windows-amd64.msi (shipped in the
# libreds package, served by the console, attached to the release).
set -eu
exe=$1
# MSI versions are numeric: 0.3.0-rc1 -> 0.3.0.
version=$(printf '%s' "$2" | sed 's/[^0-9.].*//')
here=$(dirname "$0")
out=dist/windows
mkdir -p "$out"
wixl -a x64 -D Version="$version" -D Exe="$exe" -D License=LICENSE \
	-o "$out/libreds-agent-windows-amd64.msi" "$here/libreds-agent.wxs"
