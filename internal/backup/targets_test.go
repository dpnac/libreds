package backup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/johannesboyne/gofakes3"
	"github.com/johannesboyne/gofakes3/backend/s3mem"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/webdav"
)

// exercise writes, lists and deletes through a target.
func exercise(t *testing.T, tg Target) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	defer tg.Close()
	name := ArchiveName(time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC))
	body := strings.Repeat("archive ", 5000)
	if err := tg.Put(ctx, name, strings.NewReader(body), int64(len(body))); err != nil {
		t.Fatalf("put: %v", err)
	}
	// Writing again replaces the file.
	if err := tg.Put(ctx, name, strings.NewReader(body), int64(len(body))); err != nil {
		t.Fatalf("put again: %v", err)
	}
	objs, err := tg.List(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	found := false
	for _, o := range objs {
		if strings.HasSuffix(o.Name, ".part") {
			t.Errorf("temporary file left: %s", o.Name)
		}
		if o.Name == name {
			found = o.Size == int64(len(body))
		}
	}
	if !found {
		t.Fatalf("%s not listed with its size: %+v", name, objs)
	}
	if err := tg.Delete(ctx, name); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := tg.Delete(ctx, name); err != nil {
		t.Fatalf("delete twice: %v", err)
	}
	objs, _ = tg.List(ctx)
	for _, o := range objs {
		if o.Name == name {
			t.Fatalf("%s still listed", name)
		}
	}
	if err := tg.Put(ctx, "../evil", strings.NewReader("x"), 1); err == nil {
		t.Fatal("a name with a slash was accepted")
	}
}

func TestFolderTarget(t *testing.T) {
	exercise(t, &folderTarget{dir: t.TempDir()})
	if err := (&folderTarget{dir: filepath.Join(t.TempDir(), "absent")}).Put(context.Background(), "a", strings.NewReader("x"), 1); err == nil {
		t.Fatal("missing folder accepted")
	}
}

func TestFolderAllowed(t *testing.T) {
	s := &Service{paths: Paths{DataDir: "/var/lib/libreds"}}
	for p, want := range map[string]bool{
		"/mnt/nas/libreds": true, "/media/usb": true, "/srv/backups": true, "/var/backups/libreds": true,
		"/mnt": false, "/etc/libreds": false, "/var/lib/libreds/x": false, "relative/path": false,
		"/mnt/../etc": false, "/mnt/a/": false,
	} {
		if got := s.FolderAllowed(p); got != want {
			t.Errorf("FolderAllowed(%q) = %v, want %v", p, got, want)
		}
	}
}

// sftpServer is an SSH server with an SFTP subsystem over a directory.
type sftpServer struct {
	addr   string
	hostFP string
	root   string
}

func startSFTP(t *testing.T, password string, authorized ssh.PublicKey) *sftpServer {
	t.Helper()
	_, hk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hk)
	if err != nil {
		t.Fatal(err)
	}
	conf := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if password != "" && string(p) == password {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if authorized != nil && string(k.Marshal()) == string(authorized.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}
	conf.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	root := t.TempDir()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSFTP(nc, conf, root)
		}
	}()
	return &sftpServer{addr: ln.Addr().String(), hostFP: ssh.FingerprintSHA256(signer.PublicKey()), root: root}
}

func serveSFTP(nc net.Conn, conf *ssh.ServerConfig, root string) {
	_, chans, reqs, err := ssh.NewServerConn(nc, conf)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() != "session" {
			_ = nch.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, in, err := nch.Accept()
		if err != nil {
			return
		}
		go func() {
			for req := range in {
				ok := req.Type == "subsystem" && string(req.Payload[4:]) == "sftp"
				_ = req.Reply(ok, nil)
				if ok {
					srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(root))
					if err == nil {
						_ = srv.Serve()
					}
					_ = ch.Close()
				}
			}
		}()
	}
}

func hostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, p, _ := net.SplitHostPort(addr)
	n, _ := strconv.Atoi(p)
	return h, n
}

func TestSFTPTarget(t *testing.T) {
	priv, pub, err := newSSHKey("test")
	if err != nil {
		t.Fatal(err)
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	srv := startSFTP(t, "Mot-de-passe-SFTP", k)
	host, port := hostPort(t, srv.addr)

	// Key, then password authentication; the key seen is reported.
	kt := &sftpTarget{cfg: Config{Host: host, Port: port, Username: "sauvegarde", Auth: "key", Path: "libreds/archives"}, sec: Secret{PrivateKey: priv}}
	exercise(t, kt)
	if kt.HostKey() != srv.hostFP {
		t.Fatalf("host key = %q, want %q", kt.HostKey(), srv.hostFP)
	}
	if st, err := os.Stat(filepath.Join(srv.root, "libreds", "archives")); err != nil || !st.IsDir() {
		t.Fatalf("remote folder not created: %v", err)
	}
	exercise(t, &sftpTarget{cfg: Config{Host: host, Port: port, Username: "sauvegarde", Auth: "password", HostKey: srv.hostFP},
		sec: Secret{Password: "Mot-de-passe-SFTP"}})

	// A pinned key that differs, a wrong password: refused.
	bad := &sftpTarget{cfg: Config{Host: host, Port: port, Username: "x", Auth: "password", HostKey: "SHA256:autre"}, sec: Secret{Password: "Mot-de-passe-SFTP"}}
	if _, err := bad.List(context.Background()); err == nil || !strings.Contains(err.Error(), "a changé") {
		t.Fatalf("changed host key: %v", err)
	}
	wrong := &sftpTarget{cfg: Config{Host: host, Port: port, Username: "x", Auth: "password"}, sec: Secret{Password: "faux"}}
	if _, err := wrong.List(context.Background()); err == nil {
		t.Fatal("wrong password accepted")
	}
}

func tlsServer(t *testing.T, h http.Handler) (*httptest.Server, *tls.Config) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

func TestS3Target(t *testing.T) {
	backend := s3mem.New()
	if err := backend.CreateBucket("sauvegardes"); err != nil {
		t.Fatal(err)
	}
	srv, tc := tlsServer(t, gofakes3.New(backend).Server())
	s := &Service{TLSConfig: tc}
	tg, err := s.s3Target(Config{Endpoint: strings.TrimPrefix(srv.URL, "https://"), Region: "us-east-1", Bucket: "sauvegardes",
		Prefix: "libreds/", AccessKey: "AKIATEST", PathStyle: true}, Secret{SecretKey: "secret-de-test"})
	if err != nil {
		t.Fatal(err)
	}
	exercise(t, tg)
	// Objects outside the prefix are not listed.
	if _, err := backend.PutObject("sauvegardes", "autre/fichier", nil, strings.NewReader("x"), 1, nil); err != nil {
		t.Fatal(err)
	}
	objs, err := tg.List(context.Background())
	if err != nil || len(objs) != 0 {
		t.Fatalf("list = %v, %v", objs, err)
	}
}

func TestWebDAVTarget(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "libreds"), 0o700); err != nil {
		t.Fatal(err)
	}
	dav := &webdav.Handler{FileSystem: webdav.Dir(dir), LockSystem: webdav.NewMemLS()}
	var mu sync.Mutex
	var users []string
	srv, tc := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		mu.Lock()
		users = append(users, u)
		mu.Unlock()
		if !ok || u != "sauvegarde" || p != "Mot-de-passe-DAV" {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		dav.ServeHTTP(w, r)
	}))
	s := &Service{TLSConfig: tc}
	tg, err := s.webdavTarget(Config{URL: srv.URL + "/libreds/", Username: "sauvegarde"}, Secret{Password: "Mot-de-passe-DAV"})
	if err != nil {
		t.Fatal(err)
	}
	exercise(t, tg)
	bad, _ := s.webdavTarget(Config{URL: srv.URL + "/libreds/", Username: "sauvegarde"}, Secret{Password: "faux"})
	if err := bad.Put(context.Background(), "x", strings.NewReader("x"), 1); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("wrong password: %v", err)
	}
}

// TestSMBTargetReal writes to a share of the Samba test server:
// LIBREDS_TEST_SMB_SHARE names it (user and password of the Samba tests).
func TestSMBTargetReal(t *testing.T) {
	share := os.Getenv("LIBREDS_TEST_SMB_SHARE")
	if share == "" {
		t.Skip("LIBREDS_TEST_SMB_SHARE not set")
	}
	host := os.Getenv("LIBREDS_TEST_SAMBA_ADDRESS")
	exercise(t, &smbTarget{cfg: Config{Host: host, Port: 445, Share: share, Path: "libreds/archives",
		Username: os.Getenv("LIBREDS_TEST_SAMBA_USER"), Domain: strings.ToUpper(strings.Split(os.Getenv("LIBREDS_TEST_SAMBA_DOMAIN"), ".")[0])},
		sec: Secret{Password: os.Getenv("LIBREDS_TEST_SAMBA_PASSWORD")}})
	bad := &smbTarget{cfg: Config{Host: host, Port: 445, Share: share, Username: os.Getenv("LIBREDS_TEST_SAMBA_USER")}, sec: Secret{Password: "faux"}}
	if _, err := bad.List(context.Background()); err == nil {
		t.Fatal("wrong password accepted")
	}
	_ = bad.Close()
}

func TestHostKeyFingerprint(t *testing.T) {
	_, pub, _ := newSSHKey("x")
	k, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(pub))
	want := ssh.FingerprintSHA256(k)
	for _, in := range []string{want, pub, "nas.entreprise.lan " + pub} {
		got, err := HostKeyFingerprint(in)
		if err != nil || got != want {
			t.Errorf("HostKeyFingerprint(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := HostKeyFingerprint("n'importe quoi"); err == nil {
		t.Error("garbage accepted")
	}
	_ = io.Discard
}
