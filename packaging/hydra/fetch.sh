#!/bin/sh
# LibreDS — DPNAC
# Downloads Ory Hydra (Apache-2.0) for the libreds-hydra package and checks
# it against the pinned SHA-256 of the upstream release. Output:
# packaging/hydra/bin/<arch>/{hydra,LICENSE}. Idempotent.
set -eu

VERSION=2.3.0
BASE="https://github.com/ory/hydra/releases/download/v${VERSION}"
DIR="$(cd "$(dirname "$0")" && pwd)/bin"

# arch  asset  sha256 (checksums.txt of the upstream release)
ASSETS="amd64 hydra_${VERSION}-linux_64bit.tar.gz 74b359b78b144fb4d8b2a80aedfc2a5b8d2c9a52184fdf9dd665c25afecb6b51
arm64 hydra_${VERSION}-linux_arm64.tar.gz 8efa4004e38eac68aaa3f3902ce79fe63f155bfa90f3e7ceac91972e22deccda"

echo "$ASSETS" | while read -r arch asset sum; do
	out="$DIR/$arch"
	if [ -f "$out/.sha256" ] && [ "$(cat "$out/.sha256")" = "$sum" ] && [ -x "$out/hydra" ]; then
		continue
	fi
	tmp="$(mktemp -d)"
	curl -fsSL --retry 4 -o "$tmp/$asset" "$BASE/$asset"
	echo "$sum  $tmp/$asset" | sha256sum -c --quiet -
	mkdir -p "$tmp/x"
	tar -xzf "$tmp/$asset" -C "$tmp/x" hydra LICENSE
	rm -rf "$out"
	mkdir -p "$out"
	install -m 0755 "$tmp/x/hydra" "$out/hydra"
	install -m 0644 "$tmp/x/LICENSE" "$out/LICENSE"
	echo "$sum" > "$out/.sha256"
	rm -rf "$tmp"
	echo "hydra $VERSION $arch: ok"
done
