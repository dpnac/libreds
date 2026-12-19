package backup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/ssh"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
)

// Kinds of destination.
const (
	KindFolder = "folder" // a directory of the primary (disk, NFS or USB mount)
	KindSFTP   = "sftp"
	KindS3     = "s3" // any S3-compatible object storage
	KindSMB    = "smb"
	KindWebDAV = "webdav"
)

// Status of a destination: the result of its last test or copy.
const (
	StatusUnverified = "unverified"
	StatusOK         = "ok"
	StatusFailed     = "failed"
)

// FolderRoots are the directories a folder destination may be under: the
// service can write only there (ReadWritePaths of libreds.service).
var FolderRoots = []string{"/mnt", "/media", "/srv", "/var/backups"}

// Config holds a destination's settings, never a secret.
type Config struct {
	// folder: absolute path; sftp, smb: directory on the server; webdav:
	// unused (in the URL).
	Path string `json:"path,omitempty"`
	// sftp, smb
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	Username string `json:"username,omitempty"`
	// sftp: "key" (LibreDS's own key, PublicKey to authorize) or "password".
	Auth      string `json:"auth,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
	// sftp: the server's key fingerprint (SHA256:...), pinned at the first
	// connection when not given.
	HostKey string `json:"host_key,omitempty"`
	// smb
	Share  string `json:"share,omitempty"`
	Domain string `json:"domain,omitempty"`
	// s3: host[:port] or https URL, region, bucket, key prefix.
	Endpoint  string `json:"endpoint,omitempty"`
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	Prefix    string `json:"prefix,omitempty"`
	AccessKey string `json:"access_key,omitempty"`
	PathStyle bool   `json:"path_style,omitempty"`
	// webdav: https URL of the folder.
	URL string `json:"url,omitempty"`
}

// Secret is sealed with the master key, never returned.
type Secret struct {
	Password   string `json:"password,omitempty"`
	SecretKey  string `json:"secret_key,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
}

// Destination is where archives are copied.
type Destination struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Kind      string     `json:"kind"`
	Config    Config     `json:"config"`
	Enabled   bool       `json:"enabled"`
	SecretSet bool       `json:"secret_set"`
	Status    string     `json:"status"`
	LastError string     `json:"last_error,omitempty"`
	CheckedAt *time.Time `json:"checked_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

func (d Destination) auditView() map[string]any {
	return map[string]any{"name": d.Name, "kind": d.Kind, "config": d.Config, "enabled": d.Enabled, "secret_set": d.SecretSet}
}

// DestinationInput creates or changes a destination. Kind is read at
// creation only; Config replaces the settings (the SFTP keys are kept
// unless ResetHostKey or NewKey); Password and SecretKey replace the
// secret when given.
type DestinationInput struct {
	Name         *string `json:"name"`
	Kind         string  `json:"kind"`
	Enabled      *bool   `json:"enabled"`
	Config       *Config `json:"config"`
	Password     *string `json:"password"`
	SecretKey    *string `json:"secret_key"`
	ResetHostKey bool    `json:"reset_host_key"`
	NewKey       bool    `json:"new_key"`
}

func secretAD(id string) []byte { return []byte("backup-destination:" + id) }

type storedDestination struct {
	Destination
	sealed []byte
}

func scanDestination(row pgx.Row) (storedDestination, error) {
	var d storedDestination
	var cfg []byte
	err := row.Scan(&d.ID, &d.Name, &d.Kind, &cfg, &d.sealed, &d.Enabled, &d.Status, &d.LastError, &d.CheckedAt,
		&d.CreatedAt, &d.UpdatedAt)
	if err != nil {
		return d, err //nolint:wrapcheck // callers wrap.
	}
	if err := json.Unmarshal(cfg, &d.Config); err != nil {
		return d, fmt.Errorf("destination %s settings: %w", d.Name, err)
	}
	d.SecretSet = len(d.sealed) > 0
	return d, nil
}

const destinationCols = `id, name, kind, config, secret, enabled, status, last_error, checked_at, created_at, updated_at`

// Destinations lists the destinations by name.
func (s *Service) Destinations(ctx context.Context) ([]Destination, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+destinationCols+` FROM backup_destinations ORDER BY lower(name)`)
	if err != nil {
		return nil, fmt.Errorf("list backup destinations: %w", err)
	}
	defer rows.Close()
	out := []Destination{}
	for rows.Next() {
		d, err := scanDestination(rows)
		if err != nil {
			return nil, fmt.Errorf("list backup destinations: %w", err)
		}
		out = append(out, d.Destination)
	}
	return out, rows.Err() //nolint:wrapcheck // pgx error.
}

func (s *Service) readDestination(ctx context.Context, q db.Querier, id string, lock bool) (storedDestination, error) {
	sql := `SELECT ` + destinationCols + ` FROM backup_destinations WHERE id::text = $1`
	if lock {
		sql += ` FOR UPDATE`
	}
	d, err := scanDestination(q.QueryRow(ctx, sql, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return d, ErrNotFound
	}
	if err != nil {
		return d, fmt.Errorf("read backup destination: %w", err)
	}
	return d, nil
}

// Destination returns one destination.
func (s *Service) Destination(ctx context.Context, id string) (Destination, error) {
	d, err := s.readDestination(ctx, s.pool, id, false)
	return d.Destination, err
}

func (s *Service) openSecret(d storedDestination) (Secret, error) {
	var sec Secret
	if len(d.sealed) == 0 {
		return sec, nil
	}
	plain, err := s.box.Open(d.sealed, secretAD(d.ID))
	if err != nil {
		return sec, fmt.Errorf("open the secret of destination %s: %w", d.Name, err)
	}
	if err := json.Unmarshal(plain, &sec); err != nil {
		return sec, fmt.Errorf("destination %s secret: %w", d.Name, err)
	}
	return sec, nil
}

func (s *Service) sealSecret(id string, sec Secret) ([]byte, error) {
	if sec == (Secret{}) {
		return nil, nil
	}
	plain, err := json.Marshal(sec) //nolint:gosec // sealed right below, never stored or logged in clear.
	if err != nil {
		return nil, fmt.Errorf("encode secret: %w", err)
	}
	sealed, err := s.box.Seal(plain, secretAD(id))
	if err != nil {
		return nil, fmt.Errorf("seal secret: %w", err)
	}
	return sealed, nil
}

// newSSHKey makes LibreDS's SFTP key: the private key (OpenSSH PEM) and
// the authorized_keys line to put on the server.
func newSSHKey(name string) (priv, pub string, err error) {
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate SSH key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(sk, "")
	if err != nil {
		return "", "", fmt.Errorf("encode SSH key: %w", err)
	}
	sp, err := ssh.NewPublicKey(pk)
	if err != nil {
		return "", "", fmt.Errorf("SSH public key: %w", err)
	}
	comment := "libreds-backup"
	if n := strings.Map(func(r rune) rune {
		if r == ' ' || r < 0x21 || r > 0x7e {
			return '-'
		}
		return r
	}, name); n != "" {
		comment += "-" + n
	}
	return string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " " + comment, nil
}

// HostKeyFingerprint reads a fingerprint (SHA256:...) or an SSH public
// key (as in known_hosts or authorized_keys) and returns the fingerprint.
func HostKeyFingerprint(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if strings.HasPrefix(s, "SHA256:") && !strings.ContainsAny(s, " \t") {
		return s, nil
	}
	f := strings.Fields(s)
	// known_hosts lines start with the host names.
	for i := range f {
		if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.Join(f[i:], " "))); err == nil {
			return ssh.FingerprintSHA256(k), nil
		}
	}
	return "", errors.New("invalid host key")
}

var (
	bucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	shareRe  = regexp.MustCompile(`^[^\\/:*?"<>|]{1,80}$`)
)

func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return true
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}

// remotePath checks a directory on a server: no "..", no control chars.
func remotePath(p string) (string, bool) {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	if strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) || !utf8.ValidString(p) || len(p) > 400 {
		return "", false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", false
		}
	}
	if p == "" {
		return "", true
	}
	abs := strings.HasPrefix(p, "/")
	p = path.Clean(p)
	if p == "." {
		return "", true
	}
	if !abs {
		p = strings.TrimPrefix(p, "/")
	}
	return p, true
}

// loopback reports whether host is this machine.
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && a.IsLoopback()
}

// FolderAllowed reports whether a folder destination may use p.
func (s *Service) FolderAllowed(p string) bool {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return false
	}
	if s.paths.DataDir != "" && (p == s.paths.DataDir || strings.HasPrefix(p, s.paths.DataDir+"/")) {
		return false
	}
	for _, root := range s.folderRoots() {
		if strings.HasPrefix(p, root+"/") {
			return true
		}
	}
	return false
}

// FolderRoots lists where a folder destination may be.
func (s *Service) FolderRoots() []string { return s.folderRoots() }

func (s *Service) folderRoots() []string {
	if s.TestFolderRoots != nil {
		return s.TestFolderRoots
	}
	return FolderRoots
}

func (s *Service) normalize(kind string, c Config) (Config, FieldErrors) {
	fe := FieldErrors{}
	trim := func(p *string) { *p = strings.TrimSpace(*p) }
	for _, p := range []*string{&c.Host, &c.Username, &c.Share, &c.Domain, &c.Endpoint, &c.Region, &c.Bucket, &c.AccessKey, &c.URL, &c.Auth} {
		trim(p)
	}
	c.Host = strings.TrimSuffix(strings.ToLower(c.Host), ".")
	port := func(def int) {
		if c.Port == 0 {
			c.Port = def
		}
		if c.Port < 1 || c.Port > 65535 {
			fe["config.port"] = "out_of_range"
		}
	}
	host := func() {
		if !validHost(c.Host) {
			fe["config.host"] = "invalid"
		}
	}
	keep := Config{}
	switch kind {
	case KindFolder:
		p := strings.TrimSpace(c.Path)
		if !s.FolderAllowed(p) {
			fe["config.path"] = "not_allowed"
		}
		keep.Path = p
	case KindSFTP:
		host()
		port(22)
		if c.Username == "" || strings.ContainsAny(c.Username, " \t\r\n") {
			fe["config.username"] = "required"
		}
		if c.Auth == "" {
			c.Auth = "key"
		}
		if c.Auth != "key" && c.Auth != "password" {
			fe["config.auth"] = "invalid"
		}
		p, ok := remotePath(c.Path)
		if !ok {
			fe["config.path"] = "invalid"
		}
		fp, err := HostKeyFingerprint(c.HostKey)
		if err != nil {
			fe["config.host_key"] = "invalid"
		}
		keep = Config{Host: c.Host, Port: c.Port, Username: c.Username, Auth: c.Auth, Path: p, HostKey: fp, PublicKey: c.PublicKey}
	case KindSMB:
		host()
		port(445)
		if c.Username == "" {
			fe["config.username"] = "required"
		}
		if !shareRe.MatchString(c.Share) {
			fe["config.share"] = "invalid"
		}
		p, ok := remotePath(c.Path)
		if !ok {
			fe["config.path"] = "invalid"
		}
		keep = Config{Host: c.Host, Port: c.Port, Username: c.Username, Domain: c.Domain, Share: c.Share,
			Path: strings.TrimPrefix(p, "/")}
	case KindS3:
		ep := strings.TrimSuffix(strings.TrimPrefix(c.Endpoint, "https://"), "/")
		h, pt, err := net.SplitHostPort(ep)
		if err != nil {
			h, pt = ep, ""
		}
		if strings.Contains(ep, "://") || !validHost(strings.ToLower(h)) {
			fe["config.endpoint"] = "invalid"
		}
		if pt != "" {
			if n, err := strconv.Atoi(pt); err != nil || n < 1 || n > 65535 {
				fe["config.endpoint"] = "invalid"
			}
		}
		if !bucketRe.MatchString(c.Bucket) {
			fe["config.bucket"] = "invalid"
		}
		if c.AccessKey == "" {
			fe["config.access_key"] = "required"
		}
		if c.Region == "" {
			c.Region = "us-east-1"
		}
		prefix, ok := remotePath(c.Prefix)
		if !ok {
			fe["config.prefix"] = "invalid"
		}
		prefix = strings.Trim(prefix, "/")
		if prefix != "" {
			prefix += "/"
		}
		keep = Config{Endpoint: strings.ToLower(ep), Region: c.Region, Bucket: c.Bucket, Prefix: prefix, AccessKey: c.AccessKey, PathStyle: c.PathStyle}
	case KindWebDAV:
		u, err := url.Parse(c.URL)
		switch {
		case err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "":
			fe["config.url"] = "invalid"
		case u.Scheme == "http" && !loopback(u.Hostname()):
			fe["config.url"] = "https_required"
		case u.Scheme != "https" && u.Scheme != "http":
			fe["config.url"] = "invalid"
		}
		if err == nil && !strings.HasSuffix(u.Path, "/") {
			c.URL += "/"
		}
		keep = Config{URL: c.URL, Username: c.Username}
	default:
		fe["kind"] = "invalid"
	}
	return keep, fe
}

// CreateDestination adds a destination; an SFTP destination with key
// authentication gets its own key, whose public half is in Config.
func (s *Service) CreateDestination(ctx context.Context, in DestinationInput) (Destination, error) {
	if in.Config == nil {
		in.Config = &Config{}
	}
	in.Config.PublicKey, in.Config.HostKey = "", strings.TrimSpace(in.Config.HostKey)
	var out Destination
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
			return fmt.Errorf("new destination id: %w", err)
		}
		d := storedDestination{Destination: Destination{ID: id, Kind: in.Kind, Enabled: true}}
		if in.Enabled != nil {
			d.Enabled = *in.Enabled
		}
		if in.Name != nil {
			d.Name = strings.TrimSpace(*in.Name)
		}
		cfg, fe := s.normalize(in.Kind, *in.Config)
		sec := Secret{}
		if in.Password != nil {
			sec.Password = *in.Password
		}
		if in.SecretKey != nil {
			sec.SecretKey = strings.TrimSpace(*in.SecretKey)
		}
		if in.Kind == KindSFTP && cfg.Auth == "key" && len(fe) == 0 {
			priv, pub, err := newSSHKey(d.Name)
			if err != nil {
				return err
			}
			sec.PrivateKey, cfg.PublicKey = priv, pub
		}
		d.Config = cfg
		checkDestination(&d.Destination, sec, fe)
		if len(fe) > 0 {
			return fe
		}
		sec = keepSecret(d.Kind, cfg, sec)
		sealed, err := s.sealSecret(id, sec)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(cfg) //nolint:gosec // Config holds no secret (an S3 access key is an identifier).
		if err != nil {
			return fmt.Errorf("encode destination: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO backup_destinations (id, name, kind, config, secret, enabled) VALUES ($1, $2, $3, $4, $5, $6)`,
			id, d.Name, d.Kind, raw, sealed, d.Enabled); err != nil {
			if isUnique(err) {
				return FieldErrors{"name": "taken"}
			}
			return fmt.Errorf("create backup destination: %w", err)
		}
		st, err := s.readDestination(ctx, tx, id, false)
		if err != nil {
			return err
		}
		out = st.Destination
		return audit.Record(ctx, tx, audit.Entry{Action: "backup.destination.create", TargetType: "backup_destination",
			TargetID: id, TargetName: out.Name, After: out.auditView()})
	})
	if err != nil {
		return Destination{}, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}

// keepSecret drops what the kind does not use.
func keepSecret(kind string, c Config, sec Secret) Secret {
	switch kind {
	case KindSFTP:
		if c.Auth == "key" {
			return Secret{PrivateKey: sec.PrivateKey}
		}
		return Secret{Password: sec.Password}
	case KindS3:
		return Secret{SecretKey: sec.SecretKey}
	case KindSMB, KindWebDAV:
		return Secret{Password: sec.Password}
	}
	return Secret{}
}

// checkDestination adds the name and secret errors.
func checkDestination(d *Destination, sec Secret, fe FieldErrors) {
	if d.Name == "" || utf8.RuneCountInString(d.Name) > 64 || strings.ContainsFunc(d.Name, func(r rune) bool { return r < 0x20 }) {
		fe["name"] = "invalid"
	}
	switch {
	case d.Kind == KindSFTP && d.Config.Auth == "password" && sec.Password == "":
		fe["password"] = "required"
	case d.Kind == KindSMB && sec.Password == "":
		fe["password"] = "required"
	case d.Kind == KindS3 && sec.SecretKey == "":
		fe["secret_key"] = "required"
	}
}

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// UpdateDestination changes a destination. A changed setting resets its
// status to unverified.
func (s *Service) UpdateDestination(ctx context.Context, id string, in DestinationInput) (Destination, error) {
	var out Destination
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := s.readDestination(ctx, tx, id, true)
		if err != nil {
			return err
		}
		sec, err := s.openSecret(before)
		if err != nil {
			return err
		}
		next := before.Destination
		if in.Name != nil {
			next.Name = strings.TrimSpace(*in.Name)
		}
		if in.Enabled != nil {
			next.Enabled = *in.Enabled
		}
		cfgIn := before.Config
		if in.Config != nil {
			cfgIn = *in.Config
		}
		cfgIn.PublicKey = before.Config.PublicKey
		switch {
		case in.ResetHostKey:
			cfgIn.HostKey = ""
		case in.Config == nil || strings.TrimSpace(in.Config.HostKey) == "":
			cfgIn.HostKey = before.Config.HostKey
		}
		cfg, fe := s.normalize(before.Kind, cfgIn)
		if in.Password != nil {
			sec.Password = *in.Password
		}
		if in.SecretKey != nil {
			sec.SecretKey = strings.TrimSpace(*in.SecretKey)
		}
		if before.Kind == KindSFTP && cfg.Auth == "key" && len(fe) == 0 && (in.NewKey || sec.PrivateKey == "") {
			priv, pub, err := newSSHKey(next.Name)
			if err != nil {
				return err
			}
			sec.PrivateKey, cfg.PublicKey = priv, pub
		}
		if before.Kind == KindSFTP && cfg.Auth != "key" {
			cfg.PublicKey = ""
		}
		next.Config = cfg
		checkDestination(&next, sec, fe)
		if len(fe) > 0 {
			return fe
		}
		sec = keepSecret(before.Kind, cfg, sec)
		sealed, err := s.sealSecret(id, sec)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(cfg) //nolint:gosec // Config holds no secret (an S3 access key is an identifier).
		if err != nil {
			return fmt.Errorf("encode destination: %w", err)
		}
		changed := in.Password != nil || in.SecretKey != nil || in.NewKey || in.ResetHostKey || !sameConfig(before.Config, cfg)
		status, lastErr := before.Status, before.LastError
		if changed {
			status, lastErr = StatusUnverified, ""
		}
		if _, err := tx.Exec(ctx, `
UPDATE backup_destinations SET name = $2, config = $3, secret = $4, enabled = $5, status = $6, last_error = $7, updated_at = now()
WHERE id = $1`, id, next.Name, raw, sealed, next.Enabled, status, lastErr); err != nil {
			if isUnique(err) {
				return FieldErrors{"name": "taken"}
			}
			return fmt.Errorf("update backup destination: %w", err)
		}
		st, err := s.readDestination(ctx, tx, id, false)
		if err != nil {
			return err
		}
		out = st.Destination
		return audit.Record(ctx, tx, audit.Entry{Action: "backup.destination.update", TargetType: "backup_destination",
			TargetID: id, TargetName: out.Name, Before: before.auditView(), After: out.auditView()})
	})
	if err != nil {
		return Destination{}, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}

func sameConfig(a, b Config) bool {
	x, _ := json.Marshal(a) //nolint:gosec // Config holds no secret.
	y, _ := json.Marshal(b) //nolint:gosec // Config holds no secret.
	return string(x) == string(y)
}

// DeleteDestination removes a destination (the archives it holds stay).
func (s *Service) DeleteDestination(ctx context.Context, id string) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		before, err := s.readDestination(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM backup_destinations WHERE id = $1`, id); err != nil {
			return fmt.Errorf("delete backup destination: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "backup.destination.delete", TargetType: "backup_destination",
			TargetID: id, TargetName: before.Name, Before: before.auditView()})
	})
}

// TestDestination writes, lists and deletes a small file, and records
// the result (and, for SFTP, the server's key at the first connection).
func (s *Service) TestDestination(ctx context.Context, id string) (Destination, error) {
	d, err := s.readDestination(ctx, s.pool, id, false)
	if err != nil {
		return Destination{}, err
	}
	terr := s.tryDestination(ctx, d)
	if err := s.recordDestination(ctx, d, terr); err != nil {
		return Destination{}, err
	}
	out, err := s.readDestination(ctx, s.pool, id, false)
	if err != nil {
		return Destination{}, err
	}
	actor := audit.ActorFrom(ctx)
	_ = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		return audit.Record(ctx, tx, audit.Entry{Action: "backup.destination.test", TargetType: "backup_destination",
			TargetID: id, TargetName: d.Name, Details: map[string]any{"status": out.Status, "error": out.LastError, "by": actor.Name}})
	})
	return out.Destination, nil
}

func (s *Service) tryDestination(ctx context.Context, d storedDestination) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	t, err := s.open(d)
	if err != nil {
		return err
	}
	defer t.Close()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := ".libreds-test-" + hex.EncodeToString(b)
	content := "LibreDS: test d'écriture, ce fichier peut être supprimé.\n"
	if err := t.Put(ctx, name, strings.NewReader(content), int64(len(content))); err != nil {
		return fmt.Errorf("écriture : %w", err)
	}
	if err := s.pinHostKey(ctx, d, t); err != nil {
		return err
	}
	objs, err := t.List(ctx)
	if err != nil {
		_ = t.Delete(ctx, name)
		return fmt.Errorf("liste : %w", err)
	}
	found := false
	for _, o := range objs {
		if o.Name == name && o.Size == int64(len(content)) {
			found = true
		}
	}
	if err := t.Delete(ctx, name); err != nil {
		return fmt.Errorf("suppression : %w", err)
	}
	if !found {
		return errors.New("le fichier écrit n'apparaît pas dans la liste")
	}
	return nil
}

// pinHostKey records the SFTP server's key seen at the first connection.
func (s *Service) pinHostKey(ctx context.Context, d storedDestination, t Target) error {
	hk, ok := t.(interface{ HostKey() string })
	if !ok || d.Config.HostKey != "" || hk.HostKey() == "" {
		return nil
	}
	_, err := s.pool.Exec(ctx, `UPDATE backup_destinations SET config = jsonb_set(config, '{host_key}', to_jsonb($2::text))
WHERE id = $1 AND coalesce(config->>'host_key', '') = ''`, d.ID, hk.HostKey())
	if err != nil {
		return fmt.Errorf("record the server's key: %w", err)
	}
	return nil
}

func (s *Service) recordDestination(ctx context.Context, d storedDestination, terr error) error {
	status, msg := StatusOK, ""
	if terr != nil {
		status, msg = StatusFailed, truncate(terr.Error(), 500)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE backup_destinations SET status = $2, last_error = $3, checked_at = now() WHERE id = $1`,
		d.ID, status, msg); err != nil {
		return fmt.Errorf("record destination status: %w", err)
	}
	return nil
}

func (s *Service) open(d storedDestination) (Target, error) {
	sec, err := s.openSecret(d)
	if err != nil {
		return nil, err
	}
	return s.Targets(d.Destination, sec)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
