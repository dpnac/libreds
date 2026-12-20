package samba

import (
	"slices"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestEntryAttributes(t *testing.T) {
	e := &ldap.Entry{DN: "CN=Test,DC=entreprise,DC=lan", Attributes: []*ldap.EntryAttribute{
		{Name: "sn", ByteValues: [][]byte{[]byte("Garnier")}},
		{Name: "unicodePwd", ByteValues: [][]byte{[]byte("secret")}},
		{Name: "supplementalCredentials", ByteValues: [][]byte{{1, 2}}},
		{Name: "accountExpires", ByteValues: [][]byte{[]byte("9223372036854775807")}},
		{Name: "pwdLastSet", ByteValues: [][]byte{[]byte("133000000000000000")}},
		{Name: "userAccountControl", ByteValues: [][]byte{[]byte("66050")}},
		{Name: "thumbnailPhoto", ByteValues: [][]byte{[]byte("abc")}},
		{Name: "unknownBlob", ByteValues: [][]byte{{0xff, 0x00, 0x01}}},
		{Name: "description", ByteValues: [][]byte{[]byte("ligne 1\nligne 2")}},
		{Name: "objectSid", ByteValues: [][]byte{{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}}},
		{Name: "empty"},
	}}
	got := entryAttributes(e)
	var names []string
	byName := map[string]int{}
	for i, a := range got {
		names = append(names, a.Name)
		byName[a.Name] = i
	}
	want := []string{"accountExpires", "description", "objectSid", "pwdLastSet", "sn", "thumbnailPhoto", "unknownBlob", "userAccountControl"}
	if !slices.Equal(names, want) {
		t.Fatalf("names = %v, want %v", names, want)
	}
	check := func(name, kind, value, decoded string) {
		t.Helper()
		a := got[byName[name]]
		if a.Kind != kind || a.Values[0] != value {
			t.Fatalf("%s = %+v, want kind %s value %q", name, a, kind, value)
		}
		d := ""
		if len(a.Decoded) > 0 {
			d = a.Decoded[0]
		}
		if d != decoded {
			t.Fatalf("%s decoded = %q, want %q", name, d, decoded)
		}
	}
	check("sn", "text", "Garnier", "")
	check("description", "text", "ligne 1\nligne 2", "")
	check("accountExpires", "time", "9223372036854775807", "")
	check("pwdLastSet", "time", "133000000000000000", "2022-06-18T04:26:40Z")
	check("userAccountControl", "flags", "66050", "ACCOUNTDISABLE, NORMAL_ACCOUNT, DONT_EXPIRE_PASSWORD")
	check("thumbnailPhoto", "binary", "YWJj", "3")
	check("unknownBlob", "binary", "/wAB", "3")
	check("objectSid", "sid", "AQEAAAAAAAUSAAAA", "S-1-5-18")
}

func TestUACFlags(t *testing.T) {
	for in, want := range map[string]string{
		"512":        "NORMAL_ACCOUNT",
		"0":          "",
		"x":          "",
		"1073742336": "NORMAL_ACCOUNT, 0x40000000",
	} {
		if got := uacFlags(in); got != want {
			t.Errorf("uacFlags(%s) = %q, want %q", in, got, want)
		}
	}
}
