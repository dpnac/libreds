package mail

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/testdb"
)

const (
	testUser = "envoi@entreprise.fr"
	testPass = "Mot-de-passe-SMTP-42"
)

// fakeSMTP is a small SMTP server: STARTTLS or implicit TLS, AUTH PLAIN
// and LOGIN, one refused recipient.
type fakeSMTP struct {
	t        *testing.T
	ln       net.Listener
	cert     tls.Certificate
	implicit bool
	starttls bool
	mechs    string
	refuse   string

	mu   sync.Mutex
	msgs []received
}

type received struct {
	from, auth string
	to         []string
	data       []byte
	tls        bool
}

func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: c}, pool
}

func startSMTP(t *testing.T, f *fakeSMTP) int {
	t.Helper()
	f.t = t
	var err error
	if f.implicit {
		f.ln, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{f.cert}, MinVersion: tls.VersionTLS12})
	} else {
		f.ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.ln.Close() })
	go func() {
		for {
			c, err := f.ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f.ln.Addr().(*net.TCPAddr).Port
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	tc := textproto.NewConn(c)
	secure := f.implicit
	var cur received
	authed := ""
	_ = tc.PrintfLine("220 smtp.example.test ESMTP")
	for {
		line, err := tc.ReadLine()
		if err != nil {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "EHLO", "HELO":
			lines := []string{"smtp.example.test"}
			if f.starttls && !secure {
				lines = append(lines, "STARTTLS")
			}
			if f.mechs != "" && (secure || f.mechs == "PLAIN-LOCAL") {
				lines = append(lines, "AUTH "+strings.TrimSuffix(f.mechs, "-LOCAL"))
			}
			lines = append(lines, "8BITMIME")
			for i, l := range lines {
				sep := "-"
				if i == len(lines)-1 {
					sep = " "
				}
				_ = tc.PrintfLine("250%s%s", sep, l)
			}
		case "STARTTLS":
			_ = tc.PrintfLine("220 go ahead")
			tlsConn := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}, MinVersion: tls.VersionTLS12})
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			c = tlsConn
			tc = textproto.NewConn(c)
			secure = true
		case "AUTH":
			mech, rest, _ := strings.Cut(arg, " ")
			user, pass := "", ""
			switch strings.ToUpper(mech) {
			case "PLAIN":
				b, _ := base64.StdEncoding.DecodeString(rest)
				parts := bytes.Split(b, []byte{0})
				if len(parts) == 3 {
					user, pass = string(parts[1]), string(parts[2])
				}
			case "LOGIN":
				_ = tc.PrintfLine("334 VXNlcm5hbWU6")
				l, _ := tc.ReadLine()
				u, _ := base64.StdEncoding.DecodeString(l)
				_ = tc.PrintfLine("334 UGFzc3dvcmQ6")
				l, _ = tc.ReadLine()
				p, _ := base64.StdEncoding.DecodeString(l)
				user, pass = string(u), string(p)
			}
			if user == testUser && pass == testPass {
				authed = strings.ToUpper(mech)
				_ = tc.PrintfLine("235 2.7.0 Authentication successful")
			} else {
				_ = tc.PrintfLine("535 5.7.8 Authentication credentials invalid")
			}
		case "MAIL":
			addr, _, _ := strings.Cut(strings.TrimPrefix(arg, "FROM:"), " ")
			cur = received{from: strings.Trim(addr, "<>"), auth: authed, tls: secure}
			_ = tc.PrintfLine("250 OK")
		case "RCPT":
			to := strings.Trim(strings.TrimPrefix(arg, "TO:"), "<>")
			if to == f.refuse {
				_ = tc.PrintfLine("550 5.1.1 No such user")
				continue
			}
			cur.to = append(cur.to, to)
			_ = tc.PrintfLine("250 OK")
		case "DATA":
			_ = tc.PrintfLine("354 End data with <CR><LF>.<CR><LF>")
			b, err := tc.ReadDotBytes()
			if err != nil {
				return
			}
			cur.data = b
			f.mu.Lock()
			f.msgs = append(f.msgs, cur)
			f.mu.Unlock()
			_ = tc.PrintfLine("250 OK queued")
		case "QUIT":
			_ = tc.PrintfLine("221 bye")
			return
		default:
			_ = tc.PrintfLine("502 command not implemented")
		}
	}
}

func (f *fakeSMTP) last(t *testing.T) received {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.msgs) == 0 {
		t.Fatal("no message received")
	}
	return f.msgs[len(f.msgs)-1]
}

func newService(t *testing.T, roots *x509.CertPool) (*Service, context.Context) {
	t.Helper()
	pool := testdb.New(t)
	box, err := secretbox.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s := New(pool, box)
	s.RootCAs = roots
	ctx := audit.WithActor(context.Background(), audit.Actor{Name: "admin.test"})
	return s, ctx
}

func ptr[T any](v T) *T { return &v }

func code(err error) string {
	var se *SendError
	if errors.As(err, &se) {
		return se.Code
	}
	return ""
}

func TestSettingsValidation(t *testing.T) {
	s, ctx := newService(t, nil)
	st, err := s.Settings(ctx)
	if err != nil || st.Configured || st.Status != StatusUnverified || st.Port != 587 || st.Security != StartTLS {
		t.Fatalf("defaults = %+v, %v", st, err)
	}
	if err := s.Test(ctx, "a@example.test"); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("test before configuration = %v", err)
	}
	for _, tt := range []struct {
		name  string
		in    SettingsInput
		field string
		code  string
	}{
		{"scheme in host", SettingsInput{Host: ptr("smtp://smtp.example.test"), From: ptr("a@example.test")}, "host", "invalid"},
		{"no sender", SettingsInput{Host: ptr("smtp.example.test")}, "from", "required"},
		{"name in sender", SettingsInput{Host: ptr("smtp.example.test"), From: ptr("LibreDS <a@example.test>")}, "from", "invalid"},
		{"line break in sender", SettingsInput{Host: ptr("smtp.example.test"), From: ptr("a@example.test\r\nBcc: b@example.test")}, "from", "invalid"},
		{"port", SettingsInput{Port: ptr(70000)}, "port", "invalid"},
		{"security", SettingsInput{Security: ptr("ssl")}, "security", "invalid"},
		{"user without password", SettingsInput{Host: ptr("smtp.example.test"), From: ptr("a@example.test"), Username: ptr("u")}, "password", "required"},
		{"password in clear", SettingsInput{Host: ptr("smtp.example.test"), From: ptr("a@example.test"), Security: ptr(None), Username: ptr("u"), Password: ptr("p")}, "security", "auth_requires_tls"},
		{"line break in name", SettingsInput{FromName: ptr("A\nB")}, "from_name", "invalid"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := s.UpdateSettings(ctx, tt.in)
			var fe FieldErrors
			if !errors.As(err, &fe) || fe[tt.field] != tt.code {
				t.Errorf("err = %v, want %s=%s", err, tt.field, tt.code)
			}
		})
	}
	// A relay on this machine may take a password without TLS.
	if _, err := s.UpdateSettings(ctx, SettingsInput{Host: ptr("127.0.0.1"), Port: ptr(25), Security: ptr(None), From: ptr("a@example.test"),
		Username: ptr("u"), Password: ptr("p")}); err != nil {
		t.Errorf("local relay: %v", err)
	}
	// Turned off: no server, no sender.
	if st, err := s.UpdateSettings(ctx, SettingsInput{Host: ptr(""), From: ptr(""), Username: ptr(""), Password: ptr("")}); err != nil || st.Configured || st.PasswordSet {
		t.Errorf("turned off = %+v, %v", st, err)
	}
}

func TestSend(t *testing.T) {
	cert, roots := testCert(t)
	s, ctx := newService(t, roots)
	f := &fakeSMTP{cert: cert, starttls: true, mechs: "PLAIN LOGIN", refuse: "inconnu@example.test"}
	port := startSMTP(t, f)

	st, err := s.UpdateSettings(ctx, SettingsInput{
		Host: ptr("LocalHost."), Port: ptr(port), Security: ptr(StartTLS), Username: ptr(testUser), Password: ptr(testPass),
		From: ptr("no-reply@entreprise.fr"), FromName: ptr("Annuaire Entreprise"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if st.Host != "localhost" || !st.PasswordSet || !st.Configured || st.Status != StatusUnverified {
		t.Fatalf("settings = %+v", st)
	}

	// STARTTLS + PLAIN: the test message, in UTF-8 quoted-printable.
	if err := s.Test(ctx, "claire.bernard@entreprise.fr"); err != nil {
		t.Fatalf("test: %v", err)
	}
	m := f.last(t)
	if !m.tls || m.auth != "PLAIN" || m.from != "no-reply@entreprise.fr" || len(m.to) != 1 || m.to[0] != "claire.bernard@entreprise.fr" {
		t.Fatalf("received = %+v", m)
	}
	msg, err := mail.ReadMessage(bytes.NewReader(m.data))
	if err != nil {
		t.Fatal(err)
	}
	subject, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	from, _ := mail.ParseAddress(msg.Header.Get("From"))
	body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
	if subject != "LibreDS : e-mail de test" || from.Name != "Annuaire Entreprise" || !strings.Contains(string(body), "Expéditeur : no-reply@entreprise.fr") ||
		!strings.Contains(string(body), "admin.test") || !strings.HasSuffix(msg.Header.Get("Message-Id"), "@entreprise.fr>") {
		t.Errorf("message: subject %q, from %v, body %q, headers %v", subject, from, body, msg.Header)
	}
	if st, _ := s.Settings(ctx); st.Status != StatusOK || st.CheckedAt == nil || st.LastError != "" {
		t.Errorf("status after success = %+v", st)
	}

	// A refused recipient; a message to several.
	if err := s.Send(ctx, Message{To: []string{"inconnu@example.test"}, Subject: "x", Text: "y"}); code(err) != "rejected" {
		t.Errorf("refused recipient = %v", err)
	}
	if st, _ := s.Settings(ctx); st.Status != StatusFailed || !strings.Contains(st.LastError, "550") {
		t.Errorf("status after a refusal = %+v", st)
	}
	if err := s.Send(ctx, Message{To: []string{"a@example.test", "b@example.test"}, Subject: "Réinitialisation", Text: "Bonjour\nligne 2"}); err != nil {
		t.Fatal(err)
	}
	if m := f.last(t); len(m.to) != 2 {
		t.Errorf("recipients = %v", m.to)
	}
	if err := s.Send(ctx, Message{To: []string{"a@example.test"}, Subject: "x\r\nBcc: b@example.test", Text: "y"}); err == nil {
		t.Error("header injection in the subject accepted")
	}

	// Wrong password: auth, without the password in the status.
	if _, err := s.UpdateSettings(ctx, SettingsInput{Password: ptr("Mauvais-mot-de-passe")}); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Settings(ctx); st.Status != StatusUnverified {
		t.Errorf("status after a change = %+v", st)
	}
	err = s.Test(ctx, "claire.bernard@entreprise.fr")
	if code(err) != "auth" {
		t.Errorf("wrong password = %v", err)
	}
	if st, _ := s.Settings(ctx); strings.Contains(st.LastError, "Mauvais") {
		t.Error("password in the last error")
	}
	// The audit: changes and tests, never the password.
	evs, err := audit.List(ctx, s.pool, audit.Filter{Action: "smtp."})
	if err != nil {
		t.Fatal(err)
	}
	var tests, failures int
	for _, e := range evs {
		raw := string(e.Before) + string(e.After) + string(e.Details)
		if strings.Contains(raw, testPass) || strings.Contains(raw, "Mauvais") {
			t.Errorf("password in the audit: %s", raw)
		}
		if e.Action == "smtp.test" {
			tests++
			if e.Outcome == audit.Failure {
				failures++
			}
		}
	}
	if tests != 2 || failures != 1 {
		t.Errorf("audited tests = %d, failures = %d", tests, failures)
	}

	// The certificate is checked.
	if _, err := s.UpdateSettings(ctx, SettingsInput{Password: ptr(testPass)}); err != nil {
		t.Fatal(err)
	}
	s.RootCAs = x509.NewCertPool()
	if err := s.Test(ctx, "a@example.test"); code(err) != "tls" {
		t.Errorf("untrusted certificate = %v", err)
	}
	s.RootCAs = roots

	// Nobody listens.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if _, err := s.UpdateSettings(ctx, SettingsInput{Port: ptr(closed)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Test(ctx, "a@example.test"); code(err) != "unreachable" {
		t.Errorf("closed port = %v", err)
	}
	if err := s.Test(ctx, "pas une adresse"); err == nil {
		t.Error("invalid recipient accepted")
	}
}

func TestSendImplicitTLSLogin(t *testing.T) {
	cert, roots := testCert(t)
	s, ctx := newService(t, roots)
	f := &fakeSMTP{cert: cert, implicit: true, mechs: "LOGIN"}
	port := startSMTP(t, f)
	if _, err := s.UpdateSettings(ctx, SettingsInput{
		Host: ptr("localhost"), Port: ptr(port), Security: ptr(TLS), Username: ptr(testUser), Password: ptr(testPass), From: ptr("no-reply@entreprise.fr"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Test(ctx, "a@example.test"); err != nil {
		t.Fatal(err)
	}
	if m := f.last(t); !m.tls || m.auth != "LOGIN" {
		t.Errorf("received = %+v", m)
	}
}

func TestSendWithoutStartTLS(t *testing.T) {
	cert, roots := testCert(t)
	s, ctx := newService(t, roots)
	f := &fakeSMTP{cert: cert, mechs: "PLAIN-LOCAL"}
	port := startSMTP(t, f)
	// STARTTLS asked, not offered: refused before the password is sent.
	if _, err := s.UpdateSettings(ctx, SettingsInput{
		Host: ptr("localhost"), Port: ptr(port), Username: ptr(testUser), Password: ptr(testPass), From: ptr("no-reply@entreprise.fr"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Test(ctx, "a@example.test"); code(err) != "tls" {
		t.Errorf("no STARTTLS = %v", err)
	}
	// A relay on this machine without TLS and without a password.
	if _, err := s.UpdateSettings(ctx, SettingsInput{Security: ptr(None), Username: ptr(""), Password: ptr("")}); err != nil {
		t.Fatal(err)
	}
	if err := s.Test(ctx, "a@example.test"); err != nil {
		t.Fatalf("local relay: %v", err)
	}
	if m := f.last(t); m.tls || m.auth != "" {
		t.Errorf("received = %+v", m)
	}
}
