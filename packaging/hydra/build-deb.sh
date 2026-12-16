#!/bin/sh
# LibreDS — DPNAC
# Builds dist/libreds-hydra_<version>_linux_<arch>.deb from the Hydra binary
# fetched by fetch.sh (GoReleaser post hook of the libreds build, once per
# architecture). Usage: build-deb.sh <arch> <version>
set -eu

ARCH="$1"
VERSION="$2"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
BIN="$HERE/bin/$ARCH"
[ -x "$BIN/hydra" ] || sh "$HERE/fetch.sh"

pkg="$(mktemp -d)"
chmod 0755 "$pkg"
trap 'rm -rf "$pkg"' EXIT
install -d "$pkg/DEBIAN" "$pkg/usr/lib/libreds-hydra" "$pkg/usr/share/doc/libreds-hydra"
install -m 0755 "$BIN/hydra" "$pkg/usr/lib/libreds-hydra/hydra"
{
	echo "Ory Hydra 2.3.0, https://github.com/ory/hydra (upstream release binary)."
	echo "Packaged for LibreDS by DPNAC. License: Apache-2.0."
	echo
	cat "$BIN/LICENSE"
} > "$pkg/usr/share/doc/libreds-hydra/copyright"
chmod 0644 "$pkg/usr/share/doc/libreds-hydra/copyright"
install -m 0755 "$ROOT/packaging/libreds-hydra.postinst" "$pkg/DEBIAN/postinst"
size="$(du -sk "$pkg/usr" | cut -f1)"
cat > "$pkg/DEBIAN/control" <<CONTROL
Package: libreds-hydra
Version: $VERSION
Architecture: $ARCH
Maintainer: DPNAC <release@dpnac.fr>
Installed-Size: $size
Section: admin
Priority: optional
Homepage: https://libreds.dpnac.fr
Description: Ory Hydra 2.3.0 for LibreDS single sign-on
 OpenID Connect and OAuth 2.0 server, run by libreds as a child process
 (login, consent and second factor are handled by LibreDS).
CONTROL
mkdir -p "$ROOT/dist"
dpkg-deb -Zxz --root-owner-group --build "$pkg" "$ROOT/dist/libreds-hydra_${VERSION}_linux_${ARCH}.deb" >/dev/null
