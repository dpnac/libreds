package updates

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewer(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"0.4.7", "0.4.6", true},
		{"0.4.6", "0.4.6", false},
		{"0.4.6", "0.4.7", false},
		{"0.10.0", "0.9.9", true},
		{"1.0.0", "0.99.99", true},
		{"0.5.0", "0.5.0-rc1", true},
		{"0.5.0-rc1", "0.5.0", false},
		{"0.5.0-rc10", "0.5.0-rc9", true},
		{"0.5.0-rc1", "0.5.0-beta2", true},
		{"0.4.7", "0.5.0-rc1", false},
		{"v0.4.7", "0.4.6", true},
		{"0.5.0~rc1", "0.5.0-rc1", false},
		{"0.5.0~rc2", "0.5.0-rc1", true},
		{"0.5.0", "0.5.0~rc9", true},
		{"0.5.0~rc9", "0.4.9", true},
		{"0.4.7+b1", "0.4.6", true},
		{"dev", "0.4.6", false},
		{"0.4.7", "dev", false},
	} {
		if got := Newer(tc.a, tc.b); got != tc.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCompare(t *testing.T) {
	for _, tc := range []struct{ ref, v, want string }{
		{"0.4.8", "0.4.8", "current"},
		{"0.4.8-rc1", "0.4.8~rc1", "current"},
		{"0.4.8", "0.4.7", "outdated"},
		{"0.4.8", "0.4.8~rc1", "outdated"},
		{"0.4.7", "0.4.8", "ahead"},
		{"dev", "0.4.8", ""},
		{"0.4.8", "", ""},
		{"0.4.8", "test", ""},
	} {
		if got := Compare(tc.ref, tc.v); got != tc.want {
			t.Errorf("Compare(%q, %q) = %q, want %q", tc.ref, tc.v, got, tc.want)
		}
	}
}

func TestChannel(t *testing.T) {
	if Channel("0.4.6") != "stable" || Channel("0.5.0-rc1") != "test" {
		t.Fatal("channels")
	}
}

const index = `Package: libreds-agent
Version: 0.9.9
Architecture: amd64

Package: libreds
Version: 0.4.6
Architecture: amd64

Package: libreds
Version: 0.4.7
Architecture: amd64

Package: libreds-dc
Version: 0.5.0
`

func TestLatestIn(t *testing.T) {
	v, err := LatestIn(strings.NewReader(index), "libreds")
	if err != nil || v != "0.4.7" {
		t.Fatalf("latest = %q, %v", v, err)
	}
	if _, err := LatestIn(strings.NewReader(index), "absent"); err == nil {
		t.Fatal("missing package accepted")
	}
}

func TestCheck(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		if r.Header.Get("Cookie") != "" || r.URL.RawQuery != "" {
			t.Errorf("unexpected data sent: %v", r)
		}
		_, _ = w.Write([]byte(index))
	}))
	defer srv.Close()
	c := &Checker{Repository: srv.URL + "/apt/", Suite: "trixie", Arch: "arm64", Version: "0.4.6", Client: srv.Client()}
	c.Check(context.Background())
	st := c.Status()
	if path != "/apt/dists/trixie/stable/binary-arm64/Packages" {
		t.Errorf("path = %s", path)
	}
	if !st.Available || st.Latest != "0.4.7" || st.Current != "0.4.6" || st.CheckedAt == nil || st.Error != "" {
		t.Fatalf("status = %+v", st)
	}
	c.Version = "0.4.7"
	c.Check(context.Background())
	if st := c.Status(); st.Available {
		t.Fatalf("up to date = %+v", st)
	}
	// Pre-releases look at the test channel.
	c.Version = "0.5.0-rc1"
	c.Check(context.Background())
	if path != "/apt/dists/trixie/test/binary-arm64/Packages" || c.Status().Available {
		t.Errorf("test channel: %s %+v", path, c.Status())
	}
	// Errors are kept, the last good answer too.
	srv.Close()
	c.Check(context.Background())
	if st := c.Status(); st.Error == "" || st.Latest != "0.4.7" {
		t.Errorf("after error = %+v", st)
	}
	// A development build does not check.
	d := &Checker{Version: "dev"}
	d.Run(context.Background())
	if !d.Status().Disabled {
		t.Error("dev build checks")
	}
	var nilc *Checker
	if !nilc.Status().Disabled {
		t.Error("nil checker")
	}
}
