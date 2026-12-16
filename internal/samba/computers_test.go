package samba

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/directory"
)

func TestValidComputerName(t *testing.T) {
	for name, want := range map[string]bool{
		"srv1": true, "SRV-WEB-01": true, "a": true, "123": false, "": false, "-srv": false,
		"srv-": false, "srv.lan": false, "srv_1": false, "abcdefghijklmnop": false, "abcdefghijklmno": true,
	} {
		if ValidComputerName(name) != want {
			t.Errorf("ValidComputerName(%q) = %v", name, !want)
		}
	}
}

// TestSambaComputers pre-stages a computer account; with
// LIBREDS_TEST_ADCLI=1 and adcli installed, a host joins with its
// one-time password, as libreds-agent does.
func TestSambaComputers(t *testing.T) {
	d := testDirectory(t)
	ctx := context.Background()
	ou := testOU(t, d)
	const otp = "Otp-9f3K-x7Qm-2bVd-Lw8Z"
	c, err := d.CreateComputer(ctx, "srvtest1", ou.DN, otp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteComputer(ctx, "SRVTEST1") })
	if c.Name != "SRVTEST1" || !strings.HasPrefix(c.DN, "CN=SRVTEST1,OU=") || !c.Enabled || c.Controller {
		t.Fatalf("computer = %+v", c)
	}
	if _, err := d.CreateComputer(ctx, "SrvTest1", ou.DN, otp); !errors.Is(err, directory.ErrExists) {
		t.Fatalf("second create = %v", err)
	}
	if _, err := d.CreateComputer(ctx, "bad.name", ou.DN, otp); !errors.Is(err, directory.ErrInvalidValue) {
		t.Fatalf("bad name = %v", err)
	}
	// The controllers' accounts are not ours to delete.
	dcName := strings.ToUpper(os.Getenv("LIBREDS_TEST_SAMBA_HOSTNAME"))
	if dc, err := d.Computer(ctx, dcName); err != nil || !dc.Controller {
		t.Fatalf("controller %s = %+v, %v", dcName, dc, err)
	}
	if err := d.DeleteComputer(ctx, dcName); !errors.Is(err, directory.ErrProtected) {
		t.Fatalf("delete controller = %v", err)
	}

	if os.Getenv("LIBREDS_TEST_ADCLI") == "1" {
		adcliJoin(t, d, otp)
		got, err := d.Computer(ctx, "SRVTEST1")
		if err != nil || got.DNSHostName != "srvtest1."+d.cfg.Domain {
			t.Fatalf("after join: %+v, %v", got, err)
		}
	}

	if err := d.DeleteComputer(ctx, "srvtest1"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Computer(ctx, "srvtest1"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("after delete = %v", err)
	}
}

func adcliJoin(t *testing.T, d *Directory, otp string) {
	t.Helper()
	if _, err := exec.LookPath("adcli"); err != nil {
		t.Skip("adcli not installed")
	}
	dir := t.TempDir()
	realm := strings.ToUpper(d.cfg.Domain)
	addr := os.Getenv("LIBREDS_TEST_SAMBA_ADDRESS")
	krb := "[libdefaults]\n\tdefault_realm = " + realm + "\n\trdns = false\n\tdns_lookup_kdc = false\n" +
		"[realms]\n\t" + realm + " = {\n\t\tkdc = " + addr + "\n\t}\n"
	if err := os.WriteFile(filepath.Join(dir, "krb5.conf"), []byte(krb), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("adcli", "join", "--verbose", "--domain="+d.cfg.Domain, "--domain-realm="+realm,
		"--domain-controller="+os.Getenv("LIBREDS_TEST_SAMBA_HOSTNAME")+"."+d.cfg.Domain,
		"--computer-name=SRVTEST1", "--host-fqdn=srvtest1."+d.cfg.Domain,
		"--host-keytab="+filepath.Join(dir, "krb5.keytab"), "--one-time-password="+otp)
	// 127.0.0.1 reverse-resolves to localhost here: keep the DC name.
	cmd.Env = append(os.Environ(), "KRB5_CONFIG="+filepath.Join(dir, "krb5.conf"), "LDAPSASL_NOCANON=on")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("adcli join: %v\n%s", err, out)
	}
	t.Logf("adcli join:\n%s", out)
}
