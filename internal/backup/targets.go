package backup

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cloudsoda/go-smb2"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// Object is a file of a destination.
type Object struct {
	Name    string
	Size    int64
	ModTime time.Time
}

// Target is a destination's client. Names are plain file names.
type Target interface {
	Put(ctx context.Context, name string, r io.Reader, size int64) error
	List(ctx context.Context) ([]Object, error)
	Delete(ctx context.Context, name string) error
	Close() error
}

const dialTimeout = 20 * time.Second

func checkName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("invalid file name %q", name)
	}
	return nil
}

func (s *Service) newTarget(d Destination, sec Secret) (Target, error) {
	c := d.Config
	switch d.Kind {
	case KindFolder:
		return &folderTarget{dir: c.Path}, nil
	case KindSFTP:
		return &sftpTarget{cfg: c, sec: sec}, nil
	case KindS3:
		return s.s3Target(c, sec)
	case KindSMB:
		return &smbTarget{cfg: c, sec: sec}, nil
	case KindWebDAV:
		return s.webdavTarget(c, sec)
	}
	return nil, fmt.Errorf("unknown destination kind %q", d.Kind)
}

// ------------------------------------------------------------------ folder

type folderTarget struct{ dir string }

func (t *folderTarget) Put(_ context.Context, name string, r io.Reader, _ int64) error {
	if err := checkName(name); err != nil {
		return err
	}
	st, err := os.Stat(t.dir)
	if err != nil {
		return fmt.Errorf("dossier %s : %w", t.dir, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("%s n'est pas un dossier", t.dir)
	}
	tmp := filepath.Join(t.dir, name+".part")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // directory checked by FolderAllowed.
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	_, err = io.Copy(f, r)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(t.dir, name))
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write %s: %w", name, err)
	}
	return nil
}

func (t *folderTarget) List(context.Context) ([]Object, error) {
	ents, err := os.ReadDir(t.dir)
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", t.dir, err)
	}
	var out []Object
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Object{Name: e.Name(), Size: info.Size(), ModTime: info.ModTime()})
	}
	return out, nil
}

func (t *folderTarget) Delete(_ context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(t.dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("delete %s: %w", name, err)
	}
	return nil
}

func (t *folderTarget) Close() error { return nil }

// ------------------------------------------------------------------ SFTP

type sftpTarget struct {
	cfg  Config
	sec  Secret
	conn *ssh.Client
	cl   *sftp.Client
	// seen is the server's key fingerprint at the connection.
	seen string
}

func (t *sftpTarget) HostKey() string { return t.seen }

func (t *sftpTarget) connect(ctx context.Context) error {
	if t.cl != nil {
		return nil
	}
	var auth []ssh.AuthMethod
	if t.cfg.Auth == "key" {
		signer, err := ssh.ParsePrivateKey([]byte(t.sec.PrivateKey))
		if err != nil {
			return fmt.Errorf("clé SSH de LibreDS : %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	} else {
		pw := t.sec.Password
		auth = append(auth, ssh.Password(pw), ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			a := make([]string, len(qs))
			for i := range a {
				a[i] = pw
			}
			return a, nil
		}))
	}
	pinned := t.cfg.HostKey
	conf := &ssh.ClientConfig{
		User: t.cfg.Username, Auth: auth, Timeout: dialTimeout,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			t.seen = ssh.FingerprintSHA256(key)
			if pinned != "" && pinned != t.seen {
				return fmt.Errorf("la clé du serveur a changé (%s, attendue %s) : vérifiez le serveur, puis oubliez l'ancienne clé", t.seen, pinned)
			}
			return nil
		},
	}
	addr := net.JoinHostPort(t.cfg.Host, strconv.Itoa(t.cfg.Port))
	d := net.Dialer{Timeout: dialTimeout}
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("connexion à %s : %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = nc.SetDeadline(dl)
	}
	c, chans, reqs, err := ssh.NewClientConn(nc, addr, conf)
	if err != nil {
		_ = nc.Close()
		return fmt.Errorf("SSH %s : %w", addr, err)
	}
	_ = nc.SetDeadline(time.Time{})
	t.conn = ssh.NewClient(c, chans, reqs)
	cl, err := sftp.NewClient(t.conn, sftp.UseConcurrentWrites(true))
	if err != nil {
		_ = t.conn.Close()
		return fmt.Errorf("SFTP %s : %w", addr, err)
	}
	t.cl = cl
	if t.cfg.Path != "" {
		if err := cl.MkdirAll(t.cfg.Path); err != nil {
			return fmt.Errorf("dossier %s : %w", t.cfg.Path, err)
		}
	}
	return nil
}

func (t *sftpTarget) path(name string) string {
	if t.cfg.Path == "" {
		return name
	}
	return path.Join(t.cfg.Path, name)
}

// watch closes the connection when ctx ends, so that a stalled server
// does not hold a run.
func watch(ctx context.Context, c io.Closer) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = c.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}

func (t *sftpTarget) Put(ctx context.Context, name string, r io.Reader, _ int64) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := t.connect(ctx); err != nil {
		return err
	}
	defer watch(ctx, t.conn)()
	tmp := t.path(name + ".part")
	f, err := t.cl.Create(tmp)
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	_, err = f.ReadFrom(r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = t.cl.PosixRename(tmp, t.path(name))
		if err != nil {
			// Servers without the posix-rename extension.
			_ = t.cl.Remove(t.path(name))
			err = t.cl.Rename(tmp, t.path(name))
		}
	}
	if err != nil {
		_ = t.cl.Remove(tmp)
		return fmt.Errorf("write %s: %w", name, err)
	}
	return nil
}

func (t *sftpTarget) List(ctx context.Context) ([]Object, error) {
	if err := t.connect(ctx); err != nil {
		return nil, err
	}
	dir := t.cfg.Path
	if dir == "" {
		dir = "."
	}
	ents, err := t.cl.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", dir, err)
	}
	var out []Object
	for _, e := range ents {
		if e.Mode().IsRegular() {
			out = append(out, Object{Name: e.Name(), Size: e.Size(), ModTime: e.ModTime()})
		}
	}
	return out, nil
}

func (t *sftpTarget) Delete(ctx context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := t.connect(ctx); err != nil {
		return err
	}
	if err := t.cl.Remove(t.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("delete %s: %w", name, err)
	}
	return nil
}

func (t *sftpTarget) Close() error {
	if t.cl != nil {
		_ = t.cl.Close()
	}
	if t.conn != nil {
		return t.conn.Close() //nolint:wrapcheck // closing.
	}
	return nil
}

// ------------------------------------------------------------------ S3

type s3Target struct {
	cl     *minio.Client
	bucket string
	prefix string
}

func (s *Service) transport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if s.TLSConfig != nil {
		tr.TLSClientConfig = s.TLSConfig.Clone()
	} else {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	tr.ResponseHeaderTimeout = 2 * time.Minute
	return tr
}

func (s *Service) s3Target(c Config, sec Secret) (Target, error) {
	lookup := minio.BucketLookupAuto
	if c.PathStyle {
		lookup = minio.BucketLookupPath
	}
	cl, err := minio.New(c.Endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(c.AccessKey, sec.SecretKey, ""),
		Secure: true, Region: c.Region, BucketLookup: lookup, Transport: s.transport(),
	})
	if err != nil {
		return nil, fmt.Errorf("S3 %s : %w", c.Endpoint, err)
	}
	return &s3Target{cl: cl, bucket: c.Bucket, prefix: c.Prefix}, nil
}

func (t *s3Target) Put(ctx context.Context, name string, r io.Reader, size int64) error {
	if err := checkName(name); err != nil {
		return err
	}
	if _, err := t.cl.PutObject(ctx, t.bucket, t.prefix+name, r, size,
		minio.PutObjectOptions{ContentType: "application/octet-stream"}); err != nil {
		return fmt.Errorf("S3 %s/%s%s : %w", t.bucket, t.prefix, name, err)
	}
	return nil
}

func (t *s3Target) List(ctx context.Context) ([]Object, error) {
	var out []Object
	for o := range t.cl.ListObjects(ctx, t.bucket, minio.ListObjectsOptions{Prefix: t.prefix}) {
		if o.Err != nil {
			return nil, fmt.Errorf("S3 %s : %w", t.bucket, o.Err)
		}
		name := strings.TrimPrefix(o.Key, t.prefix)
		if name == "" || strings.Contains(name, "/") {
			continue
		}
		out = append(out, Object{Name: name, Size: o.Size, ModTime: o.LastModified})
	}
	return out, nil
}

func (t *s3Target) Delete(ctx context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := t.cl.RemoveObject(ctx, t.bucket, t.prefix+name, minio.RemoveObjectOptions{}); err != nil {
		return fmt.Errorf("S3 delete %s : %w", name, err)
	}
	return nil
}

func (t *s3Target) Close() error { return nil }

// ------------------------------------------------------------------ SMB

type smbTarget struct {
	cfg   Config
	sec   Secret
	sess  *smb2.Session
	share *smb2.Share
}

func (t *smbTarget) connect(ctx context.Context) error {
	if t.share != nil {
		return nil
	}
	d := &smb2.Dialer{
		// Signed messages: a host in between cannot change what is written.
		Negotiator: smb2.Negotiator{RequireMessageSigning: true},
		Initiator:  &smb2.NTLMInitiator{User: t.cfg.Username, Password: t.sec.Password, Domain: t.cfg.Domain},
	}
	addr := net.JoinHostPort(t.cfg.Host, strconv.Itoa(t.cfg.Port))
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	sess, err := d.Dial(dctx, addr)
	if err != nil {
		return fmt.Errorf("SMB %s : %w", addr, err)
	}
	t.sess = sess
	share, err := sess.Mount(t.cfg.Share)
	if err != nil {
		_ = sess.Logoff()
		t.sess = nil
		return fmt.Errorf("partage %s : %w", t.cfg.Share, err)
	}
	t.share = share
	if t.cfg.Path != "" {
		if err := share.WithContext(ctx).MkdirAll(t.smbPath(""), 0o700); err != nil {
			return fmt.Errorf("dossier %s : %w", t.cfg.Path, err)
		}
	}
	return nil
}

func (t *smbTarget) smbPath(name string) string {
	p := strings.ReplaceAll(t.cfg.Path, "/", `\`)
	switch {
	case name == "":
		return p
	case p == "":
		return name
	}
	return p + `\` + name
}

func (t *smbTarget) Put(ctx context.Context, name string, r io.Reader, _ int64) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := t.connect(ctx); err != nil {
		return err
	}
	sh := t.share.WithContext(ctx)
	tmp := t.smbPath(name + ".part")
	f, err := sh.Create(tmp)
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	_, err = io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		_ = sh.Remove(t.smbPath(name))
		err = sh.Rename(tmp, t.smbPath(name))
	}
	if err != nil {
		_ = sh.Remove(tmp)
		return fmt.Errorf("write %s: %w", name, err)
	}
	return nil
}

func (t *smbTarget) List(ctx context.Context) ([]Object, error) {
	if err := t.connect(ctx); err != nil {
		return nil, err
	}
	dir := t.smbPath("")
	ents, err := t.share.WithContext(ctx).ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", t.cfg.Path, err)
	}
	var out []Object
	for _, e := range ents {
		if e.Mode().IsRegular() {
			out = append(out, Object{Name: e.Name(), Size: e.Size(), ModTime: e.ModTime()})
		}
	}
	return out, nil
}

func (t *smbTarget) Delete(ctx context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := t.connect(ctx); err != nil {
		return err
	}
	if err := t.share.WithContext(ctx).Remove(t.smbPath(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("delete %s: %w", name, err)
	}
	return nil
}

func (t *smbTarget) Close() error {
	if t.share != nil {
		_ = t.share.Umount()
	}
	if t.sess != nil {
		return t.sess.Logoff() //nolint:wrapcheck // closing.
	}
	return nil
}

// ------------------------------------------------------------------ WebDAV

type webdavTarget struct {
	base *url.URL
	user string
	pass string
	hc   *http.Client
}

func (s *Service) webdavTarget(c Config, sec Secret) (Target, error) {
	u, err := url.Parse(c.URL)
	if err != nil {
		return nil, fmt.Errorf("WebDAV URL: %w", err)
	}
	return &webdavTarget{base: u, user: c.Username, pass: sec.Password, hc: &http.Client{Transport: s.transport(),
		// Redirects would resend the credentials elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (t *webdavTarget) do(ctx context.Context, method, name string, body io.Reader, size int64, hdr map[string]string) (*http.Response, error) {
	u := *t.base
	if name != "" {
		u.Path += name
		u.RawPath = ""
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, fmt.Errorf("WebDAV request: %w", err)
	}
	if size >= 0 && body != nil {
		req.ContentLength = size
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if t.user != "" || t.pass != "" {
		req.SetBasicAuth(t.user, t.pass)
	}
	res, err := t.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("WebDAV %s : %w", method, err)
	}
	return res, nil
}

func davStatus(method string, res *http.Response) error {
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(res.Body, 300))
	msg := strings.TrimSpace(string(b))
	if len(msg) > 120 || strings.Contains(msg, "<") {
		msg = ""
	}
	return fmt.Errorf("WebDAV %s : %s %s", method, res.Status, msg)
}

func (t *webdavTarget) Put(ctx context.Context, name string, r io.Reader, size int64) error {
	if err := checkName(name); err != nil {
		return err
	}
	res, err := t.do(ctx, http.MethodPut, url.PathEscape(name), r, size, map[string]string{"Content-Type": "application/octet-stream"})
	if err != nil {
		return err
	}
	defer res.Body.Close()
	return davStatus("PUT", res)
}

type davMultistatus struct {
	Responses []struct {
		Href string `xml:"href"`
		Prop struct {
			Length   int64  `xml:"getcontentlength"`
			Modified string `xml:"getlastmodified"`
			Type     struct {
				Collection *struct{} `xml:"collection"`
			} `xml:"resourcetype"`
		} `xml:"propstat>prop"`
	} `xml:"response"`
}

const propfindBody = `<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:"><d:prop><d:getcontentlength/><d:getlastmodified/><d:resourcetype/></d:prop></d:propfind>`

func (t *webdavTarget) List(ctx context.Context) ([]Object, error) {
	res, err := t.do(ctx, "PROPFIND", "", strings.NewReader(propfindBody), int64(len(propfindBody)),
		map[string]string{"Depth": "1", "Content-Type": "application/xml; charset=utf-8"})
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if err := davStatus("PROPFIND", res); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("WebDAV PROPFIND: %w", err)
	}
	var ms davMultistatus
	if err := xml.NewDecoder(bytes.NewReader(data)).Decode(&ms); err != nil {
		return nil, fmt.Errorf("WebDAV PROPFIND : réponse illisible : %w", err)
	}
	var out []Object
	for _, r := range ms.Responses {
		if r.Prop.Type.Collection != nil {
			continue
		}
		h, err := url.Parse(r.Href)
		if err != nil {
			continue
		}
		name := path.Base(h.Path)
		if name == "" || name == "/" || name == "." {
			continue
		}
		o := Object{Name: name, Size: r.Prop.Length}
		if tm, err := http.ParseTime(r.Prop.Modified); err == nil {
			o.ModTime = tm
		}
		out = append(out, o)
	}
	return out, nil
}

func (t *webdavTarget) Delete(ctx context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	res, err := t.do(ctx, http.MethodDelete, url.PathEscape(name), nil, -1, nil)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return nil
	}
	return davStatus("DELETE", res)
}

func (t *webdavTarget) Close() error {
	t.hc.CloseIdleConnections()
	return nil
}
