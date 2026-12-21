package dirsvc

import (
	"errors"
	"slices"
	"testing"

	"github.com/dpnac/libreds/internal/directory"
)

func TestCanonicalPrefix(t *testing.T) {
	for _, c := range []struct{ in, want, code string }{
		{"198.51.100.0/24", "198.51.100.0/24", ""},
		{" 2001:DB8:10::/48 ", "2001:db8:10::/48", ""},
		{"198.51.100.7/24", "", "not_network"},
		{"0.0.0.0/0", "", "too_wide"},
		{"198.51.100.0", "", "invalid"},
		{"fe80::%eth0/64", "", "invalid"},
		{"::ffff:198.51.100.0/120", "", "invalid"},
	} {
		got, code := CanonicalPrefix(c.in)
		if got != c.want || code != c.code {
			t.Errorf("CanonicalPrefix(%q) = %q, %q", c.in, got, code)
		}
	}
}

func topo() directory.Topology {
	srv := func(h string) []directory.SiteServer { return []directory.SiteServer{{Name: h, DNSHostName: h}} }
	return directory.Topology{
		Sites: []directory.Site{
			{ID: "a", Name: "Siege", Servers: srv("dc1.entreprise.lan")},
			{ID: "b", Name: "Agence", Servers: srv("dc2.entreprise.lan")},
			{ID: "c", Name: "Vide"},
		},
		Links: []directory.SiteLink{{ID: "l1", Name: "DEFAULTIPSITELINK", SiteIDs: []string{"a", "b"}, Cost: 100, ReplInterval: 180}},
	}
}

func TestUnlinked(t *testing.T) {
	top := topo()
	if got := unlinked(top); len(got) != 0 {
		t.Fatalf("unlinked = %v", got)
	}
	cut := withLink(top, "l1", nil)
	err := refuseUnlinked(top, cut)
	var ue *UnlinkedError
	if !errors.As(err, &ue) || !errors.Is(err, ErrSiteUnlinked) || !slices.Equal(ue.Sites, []string{"Agence", "Siege"}) {
		t.Fatalf("refuseUnlinked = %v", err)
	}
	// A site with no controller does not need a link.
	if err := refuseUnlinked(top, withLink(top, "l2", &directory.SiteLink{ID: "l2", SiteIDs: []string{"c"}})); err != nil {
		t.Fatal(err)
	}
	// Already cut off: changing something else is not refused.
	if err := refuseUnlinked(cut, withLink(cut, "", nil)); err != nil {
		t.Fatal(err)
	}
}

func TestCheckLink(t *testing.T) {
	top := topo()
	_, fe := checkLink(SiteLinkInput{Name: "Siege-Agence", SiteIDs: []string{"a", "c", "a"}, Cost: 100, ReplInterval: 60}, top, "")
	if len(fe) != 0 {
		t.Fatal(fe)
	}
	_, fe = checkLink(SiteLinkInput{Name: "defaultipsitelink", SiteIDs: []string{"a"}, Cost: 0, ReplInterval: 20}, top, "")
	want := FieldErrors{"name": "taken", "site_ids": "too_few", "cost": "out_of_range", "repl_interval": "not_multiple_of_15"}
	if len(fe) != len(want) {
		t.Fatalf("fields = %v", fe)
	}
	for k, v := range want {
		if fe[k] != v {
			t.Fatalf("fields = %v", fe)
		}
	}
	if _, fe = checkLink(SiteLinkInput{Name: "DEFAULTIPSITELINK", SiteIDs: []string{"a"}, Cost: 100, ReplInterval: 180}, top, "l1"); len(fe) != 0 {
		t.Fatalf("update of the default link: %v", fe)
	}
	if _, fe = checkLink(SiteLinkInput{Name: "x", SiteIDs: []string{"a", "zz"}, Cost: 1, ReplInterval: 10080}, top, ""); fe["site_ids"] != "invalid" {
		t.Fatalf("unknown site: %v", fe)
	}
}

func TestCheckSite(t *testing.T) {
	top := topo()
	for name, code := range map[string]string{"Lyon": "", "Agence-2": "", "siege": "taken", "Siège": "invalid", "a b": "invalid", "-x": "invalid", "": "invalid"} {
		_, fe := checkSite(SiteInput{Name: name}, top, "")
		if fe["name"] != code {
			t.Errorf("site %q: %v", name, fe)
		}
	}
	if _, fe := checkSite(SiteInput{Name: "Siege"}, top, "a"); len(fe) != 0 {
		t.Fatal(fe)
	}
}
