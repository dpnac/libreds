package samba

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/directory"
)

func TestSambaSites(t *testing.T) {
	d := testDirectory(t)
	ctx := context.Background()
	top, err := d.Topology(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(top.Sites) == 0 || len(top.Links) == 0 {
		t.Fatalf("topology = %+v", top)
	}
	home := slices.IndexFunc(top.Sites, func(s directory.Site) bool { return len(s.Servers) > 0 })
	if home < 0 {
		t.Fatalf("no site holds the controller: %+v", top.Sites)
	}
	homeID, dc := top.Sites[home].ID, top.Sites[home].Servers[0].DNSHostName

	suffix := time.Now().Format("150405")
	name := "Agence-" + suffix
	id, err := d.CreateSite(ctx, name, "Agence de test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.MoveServer(context.Background(), dc, homeID)
		top, _ := d.Topology(context.Background())
		for _, s := range top.Subnets {
			if s.SiteID == id {
				_ = d.DeleteSubnet(context.Background(), s.ID)
			}
		}
		_ = d.DeleteSite(context.Background(), id)
	})
	if _, err := d.CreateSite(ctx, name, ""); !errors.Is(err, directory.ErrExists) {
		t.Fatalf("duplicate site: %v", err)
	}
	renamed := "Lyon-" + suffix
	if err := d.UpdateSite(ctx, id, renamed, ""); err != nil {
		t.Fatal(err)
	}

	sub, err := d.CreateSubnet(ctx, directory.Subnet{Prefix: "198.51.100.0/24", SiteID: id, Description: "Bureaux", Location: "Lyon"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateSubnet(ctx, directory.Subnet{Prefix: "2001:db8:10::/48", SiteID: id}); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteSite(ctx, id); !errors.Is(err, directory.ErrSiteNotEmpty) {
		t.Fatalf("delete site with subnets: %v", err)
	}
	if err := d.UpdateSubnet(ctx, directory.Subnet{ID: sub, Prefix: "198.51.100.0/25", SiteID: homeID}); err != nil {
		t.Fatal(err)
	}

	link, err := d.CreateSiteLink(ctx, directory.SiteLink{Name: "Siege-Lyon-" + suffix, SiteIDs: []string{homeID, id}, Cost: 200, ReplInterval: 30})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.MoveServer(ctx, dc, id); err != nil {
		t.Fatal(err)
	}
	top, err = d.Topology(ctx)
	if err != nil {
		t.Fatal(err)
	}
	si := slices.IndexFunc(top.Sites, func(s directory.Site) bool { return s.ID == id })
	if si < 0 || top.Sites[si].Name != renamed || top.Sites[si].Description != "" || len(top.Sites[si].Servers) != 1 {
		t.Fatalf("site = %+v", top.Sites)
	}
	ni := slices.IndexFunc(top.Subnets, func(s directory.Subnet) bool { return s.ID == sub })
	if ni < 0 || top.Subnets[ni].Prefix != "198.51.100.0/25" || top.Subnets[ni].SiteID != homeID || top.Subnets[ni].Description != "" {
		t.Fatalf("subnet = %+v", top.Subnets)
	}
	li := slices.IndexFunc(top.Links, func(l directory.SiteLink) bool { return l.ID == link })
	if li < 0 || top.Links[li].Cost != 200 || top.Links[li].ReplInterval != 30 || len(top.Links[li].SiteIDs) != 2 {
		t.Fatalf("link = %+v", top.Links)
	}
	// The renamed site is still in the link (DN references follow).
	if !slices.Contains(top.Links[li].SiteIDs, id) {
		t.Fatalf("link lost the renamed site: %+v", top.Links[li])
	}
	if err := d.DeleteSite(ctx, id); !errors.Is(err, directory.ErrSiteNotEmpty) {
		t.Fatalf("delete site with a controller: %v", err)
	}
	if err := d.MoveServer(ctx, dc, homeID); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateSiteLink(ctx, directory.SiteLink{ID: link, Name: "Lien-" + suffix, SiteIDs: []string{homeID, id}, Cost: 50, ReplInterval: 15, Description: "WAN"}); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteSiteLink(ctx, link); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteSubnet(ctx, sub); err != nil {
		t.Fatal(err)
	}
	top, _ = d.Topology(ctx)
	for _, s := range top.Subnets {
		if s.SiteID == id {
			if err := d.DeleteSubnet(ctx, s.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A site in a link: deleting it takes it out of the link.
	keep := slices.IndexFunc(top.Links, func(l directory.SiteLink) bool { return slices.Contains(l.SiteIDs, homeID) })
	other := top.Links[keep]
	if err := d.UpdateSiteLink(ctx, directory.SiteLink{ID: other.ID, Name: other.Name, SiteIDs: append(slices.Clone(other.SiteIDs), id),
		Cost: other.Cost, ReplInterval: other.ReplInterval, Description: other.Description}); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteSite(ctx, id); err != nil {
		t.Fatal(err)
	}
	top, _ = d.Topology(ctx)
	for _, l := range top.Links {
		if l.ID == other.ID && (slices.Contains(l.SiteIDs, id) || len(l.SiteIDs) != len(other.SiteIDs)) {
			t.Fatalf("link after site deletion = %+v", l)
		}
	}
	if slices.ContainsFunc(top.Sites, func(s directory.Site) bool { return s.ID == id }) {
		t.Fatal("site still there")
	}
}
