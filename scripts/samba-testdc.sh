#!/bin/bash
# LibreDS — DPNAC
# Starts a throwaway Samba AD DC on 127.0.0.1 for the connector tests
# (fictitious domain entreprise.lan), then prints the LIBREDS_TEST_SAMBA_*
# variables to export. Run as root; needs the samba-ad-dc package.
#
#   eval "$(sudo scripts/samba-testdc.sh /tmp/libreds-testdc)"
#   go test ./internal/samba/
#
# Stop it with: sudo kill "$(cat /tmp/libreds-testdc/var/run/samba.pid)"
set -eu
dir=${1:?usage: $0 DIR}
pass='Adm1n-Passw0rd!'

# samba-tool needs the Python its modules were built for, which is not
# always the default python3.
py=
for p in /usr/bin/python3 /usr/bin/python3.*; do
	case $p in *-config) continue ;; esac
	if [ -x "$p" ] && "$p" -c 'import samba' 2>/dev/null; then py=$p; break; fi
done
[ -n "$py" ] || { echo "samba-testdc: no Python with the samba module" >&2; exit 1; }

if [ -f "$dir/var/run/samba.pid" ]; then
	kill "$(cat "$dir/var/run/samba.pid")" 2>/dev/null || true
	sleep 1
fi
rm -rf "$dir"
mkdir -p "$dir"
"$py" /usr/bin/samba-tool domain provision --targetdir="$dir" \
	--realm=ENTREPRISE.LAN --domain=ENTREPRISE --server-role=dc \
	--dns-backend=SAMBA_INTERNAL --adminpass="$pass" --use-rfc2307 \
	--host-name=dc1 --host-ip=127.0.0.1 \
	--option="interfaces=lo" --option="bind interfaces only=yes" \
	>"$dir.provision.log" 2>&1 || { tail -20 "$dir.provision.log" >&2; exit 1; }
samba -D -s "$dir/etc/smb.conf"

i=0
until [ -f "$dir/private/tls/ca.pem" ] && (exec 3<>/dev/tcp/127.0.0.1/636) 2>/dev/null; do
	i=$((i + 1))
	[ $i -lt 60 ] || { echo "samba-testdc: LDAPS did not come up" >&2; exit 1; }
	sleep 1
done
# The ldap/ service names a member's join needs (adcli, realm join): a
# real controller registers them at startup, not always in a container.
"$py" /usr/sbin/samba_spnupdate -s "$dir/etc/smb.conf" >/dev/null 2>&1 || true
chmod 0644 "$dir/private/tls/ca.pem"
chmod 0755 "$dir" "$dir/private" "$dir/private/tls"

cat <<VARS
export LIBREDS_TEST_SAMBA_ADDRESS=127.0.0.1
export LIBREDS_TEST_SAMBA_HOSTNAME=dc1
export LIBREDS_TEST_SAMBA_DOMAIN=entreprise.lan
export LIBREDS_TEST_SAMBA_USER=Administrator
export LIBREDS_TEST_SAMBA_PASSWORD='$pass'
export LIBREDS_TEST_SAMBA_CA=$dir/private/tls/ca.pem
VARS
