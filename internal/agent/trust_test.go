package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/selftls"
)

// testCA returns the PEM of a new internal CA (as the console's).
func testCA(t *testing.T) (ca, leaf string) {
	t.Helper()
	dir := t.TempDir()
	f, err := selftls.Ensure(dir, []string{"libreds.example.test"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f.CACert)
	if err != nil {
		t.Fatal(err)
	}
	l, err := os.ReadFile(filepath.Clean(f.CertFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(b), string(l)
}

func TestParseTrustedCAs(t *testing.T) {
	ca, chain := testCA(t)
	got, err := ParseTrustedCAs([]string{ca})
	if err != nil || len(got) != 1 || len(got[0].SHA256) != 64 || !strings.Contains(got[0].Name, "LibreDS") || string(got[0].PEM()) != ca {
		t.Fatalf("got %+v, %v", got, err)
	}
	leafOnly := chain[:strings.Index(chain, "-----END CERTIFICATE-----")+len("-----END CERTIFICATE-----\n")]
	for name, bad := range map[string]string{"not PEM": "x", "two certificates": chain, "not a CA": leafOnly, "key": "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n"} {
		if _, err := ParseTrustedCAs([]string{ca, bad}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
