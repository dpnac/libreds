package samba

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

func testCA(t *testing.T, cn string) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestPublishPKI(t *testing.T) {
	d := testDirectory(t)
	ctx := context.Background()
	name := "LibreDS Test CA " + time.Now().Format("150405.000000")
	ca1, ca2 := testCA(t, name), testCA(t, "Autre CA")
	if err := d.PublishCertificationAuthority(ctx, name, ca1); err != nil {
		t.Fatal(err)
	}
	// Idempotent, and another authority is kept beside it in NTAuth.
	if err := d.PublishCertificationAuthority(ctx, name, ca1); err != nil {
		t.Fatal(err)
	}
	if err := d.PublishCertificationAuthority(ctx, name+" 2", ca2); err != nil {
		t.Fatal(err)
	}
	c, err := d.conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	values := func(dn, attr string) [][]byte {
		t.Helper()
		es, err := search(c, dn, ldap.ScopeBaseObject, "(objectClass=*)", []string{attr})
		if err != nil || len(es) != 1 {
			t.Fatalf("%s: %v", dn, err)
		}
		return es[0].GetRawAttributeValues(attr)
	}
	has := func(vs [][]byte, v []byte) bool {
		for _, x := range vs {
			if bytes.Equal(x, v) {
				return true
			}
		}
		return false
	}
	pki := d.pkiDN()
	nt := values("CN=NTAuthCertificates,"+pki, "cACertificate")
	if !has(nt, ca1) || !has(nt, ca2) {
		t.Fatalf("NTAuth has %d certificates", len(nt))
	}
	if v := values("CN="+name+",CN=Certification Authorities,"+pki, "cACertificate"); len(v) != 1 || !has(v, ca1) {
		t.Fatal("root not published")
	}
	if v := values("CN="+name+",CN=AIA,"+pki, "cACertificate"); !has(v, ca1) {
		t.Fatal("AIA not published")
	}
	if err := d.UnpublishNTAuth(ctx, ca2); err != nil {
		t.Fatal(err)
	}
	if nt := values("CN=NTAuthCertificates,"+pki, "cACertificate"); has(nt, ca2) || !has(nt, ca1) {
		t.Fatal("NTAuth after removal")
	}

	for _, crl := range [][]byte{[]byte("crl-1"), []byte("crl-2")} {
		if err := d.PublishRevocationList(ctx, "LibreDS", name, crl); err != nil {
			t.Fatal(err)
		}
		if v := values("CN="+name+",CN=LibreDS,CN=CDP,"+pki, "certificateRevocationList"); len(v) != 1 || !bytes.Equal(v[0], crl) {
			t.Fatalf("CRL = %q", v)
		}
	}
	for _, dn := range []string{"CN=" + name + ",CN=LibreDS,CN=CDP," + pki, "CN=" + name + ",CN=Certification Authorities," + pki,
		"CN=" + name + ",CN=AIA," + pki, "CN=" + name + " 2,CN=Certification Authorities," + pki, "CN=" + name + " 2,CN=AIA," + pki} {
		_ = c.Del(ldap.NewDelRequest(dn, nil))
	}
	_ = d.UnpublishNTAuth(ctx, ca1)

	// Accounts carry their SID.
	us, err := d.Users(ctx)
	if err != nil || len(us) == 0 {
		t.Fatal(err)
	}
	for _, u := range us {
		if len(u.SID) < 12 || u.SID[:9] != "S-1-5-21-" {
			t.Errorf("%s: SID %q", u.Login, u.SID)
		}
	}
}
