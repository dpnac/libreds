// Package mail sends e-mail through the SMTP server set in the console:
// STARTTLS, implicit TLS or (for a relay on the same machine) none, with
// a username and password sealed with the master key.
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/secretbox"
)

// Security of the connection to the server.
const (
	StartTLS = "starttls" // submission, port 587
	TLS      = "tls"      // implicit TLS, port 465
	None     = "none"     // plain text: only to a relay on this machine with a password
)

// Status of the last send.
const (
	StatusUnverified = "unverified"
	StatusOK         = "ok"
	StatusFailed     = "failed"
)

const (
	dialTimeout = 15 * time.Second
	sendTimeout = 45 * time.Second
	maxRcpt     = 50
	passwordAD  = "smtp-password"
)

// Errors.
var (
	// ErrNotConfigured: no server or no sender address.
	ErrNotConfigured = errors.New("mail: no SMTP server configured")
)

// SendError is a failed send, with what failed: unreachable (connection),
// tls (handshake or STARTTLS), auth (username or password refused),
// rejected (sender, recipient or message refused), failed (other).
type SendError struct {
	Code string
	Err  error
}

func (e *SendError) Error() string { return "mail: " + e.Code + ": " + e.Err.Error() }
func (e *SendError) Unwrap() error { return e.Err }

func fail(code string, err error) error { return &SendError{Code: code, Err: err} }

// FieldErrors maps JSON fields to error codes.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

// Settings of the SMTP server. The password is never returned.
type Settings struct {
	Host        string     `json:"host"`
	Port        int        `json:"port"`
	Security    string     `json:"security"`
	Username    string     `json:"username"`
	PasswordSet bool       `json:"password_set"`
	From        string     `json:"from"`
	FromName    string     `json:"from_name"`
	Configured  bool       `json:"configured"`
	Status      string     `json:"status"`
	LastError   string     `json:"last_error,omitempty"`
	CheckedAt   *time.Time `json:"checked_at,omitempty"`
	UpdatedAt   time.Time  `json:"updated_at"`
	UpdatedBy   string     `json:"updated_by,omitempty"`
}

// auditView is what the audit keeps of the settings: no password.
func (s Settings) auditView() map[string]any {
	return map[string]any{"host": s.Host, "port": s.Port, "security": s.Security, "username": s.Username,
		"password_set": s.PasswordSet, "from": s.From, "from_name": s.FromName}
}

// SettingsInput changes the settings; nil fields are kept. An empty
// Password removes it; an empty Host turns sending off.
type SettingsInput struct {
	Host     *string `json:"host"`
	Port     *int    `json:"port"`
	Security *string `json:"security"`
	Username *string `json:"username"`
	Password *string `json:"password"`
	From     *string `json:"from"`
	FromName *string `json:"from_name"`
}

// Message is a plain text e-mail.
type Message struct {
	To      []string
	Subject string
	Text    string
}

// Service keeps the settings and sends.
type Service struct {
	pool *pgxpool.Pool
	box  *secretbox.Box
	now  func() time.Time
	// RootCAs verifies the server's certificate (nil: the system's).
	RootCAs *x509.CertPool
}

// New returns the service.
func New(pool *pgxpool.Pool, box *secretbox.Box) *Service {
	return &Service{pool: pool, box: box, now: time.Now}
}

type stored struct {
	Settings
	password []byte
}

func read(ctx context.Context, q db.Querier) (stored, error) {
	var st stored
	err := q.QueryRow(ctx, `
SELECT host, port, security, username, password, from_address, from_name, status, last_error, checked_at, updated_at, updated_by
FROM smtp_settings`).Scan(&st.Host, &st.Port, &st.Security, &st.Username, &st.password, &st.From, &st.FromName,
		&st.Status, &st.LastError, &st.CheckedAt, &st.UpdatedAt, &st.UpdatedBy)
	if err != nil {
		return st, fmt.Errorf("read SMTP settings: %w", err)
	}
	st.PasswordSet = len(st.password) > 0
	st.Configured = st.Host != "" && st.From != ""
	return st, nil
}

// Settings returns the settings.
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	st, err := read(ctx, s.pool)
	return st.Settings, err
}

// UpdateSettings validates and saves the settings. A change of server,
// account or sender makes the status unverified again.
func (s *Service) UpdateSettings(ctx context.Context, in SettingsInput) (Settings, error) {
	var after stored
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := read(ctx, tx)
		if err != nil {
			return err
		}
		next := before
		set := func(dst *string, v *string) {
			if v != nil {
				*dst = strings.TrimSpace(*v)
			}
		}
		set(&next.Host, in.Host)
		set(&next.Security, in.Security)
		set(&next.Username, in.Username)
		set(&next.From, in.From)
		set(&next.FromName, in.FromName)
		next.Host = strings.TrimSuffix(strings.ToLower(next.Host), ".")
		if in.Port != nil {
			next.Port = *in.Port
		}
		sealed := before.password
		if in.Password != nil {
			if *in.Password == "" {
				sealed = nil
			} else {
				if sealed, err = s.box.Seal([]byte(*in.Password), []byte(passwordAD)); err != nil {
					return fmt.Errorf("seal SMTP password: %w", err)
				}
			}
		}
		next.PasswordSet = len(sealed) > 0
		if fe := validate(next.Settings, in.Password); len(fe) > 0 {
			return fe
		}
		changed := in.Password != nil || next.Host != before.Host || next.Port != before.Port || next.Security != before.Security ||
			next.Username != before.Username || next.From != before.From
		status, lastErr := before.Status, before.LastError
		if changed {
			status, lastErr = StatusUnverified, ""
		}
		if _, err := tx.Exec(ctx, `
UPDATE smtp_settings SET host = $1, port = $2, security = $3, username = $4, password = $5, from_address = $6, from_name = $7,
    status = $8, last_error = $9, updated_at = now(), updated_by = $10`,
			next.Host, next.Port, next.Security, next.Username, sealed, next.From, next.FromName, status, lastErr,
			audit.ActorFrom(ctx).Name); err != nil {
			return fmt.Errorf("update SMTP settings: %w", err)
		}
		if after, err = read(ctx, tx); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "smtp.settings", TargetType: "settings", TargetName: "smtp",
			Before: before.auditView(), After: after.auditView()})
	})
	if err != nil {
		return Settings{}, err //nolint:wrapcheck // wrapped inside.
	}
	return after.Settings, nil
}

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
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// loopback: a relay on this machine, the only server reached without TLS
// with a password (net/smtp refuses otherwise).
func loopback(h string) bool {
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(strings.Trim(h, "[]"))
	return err == nil && a.IsLoopback()
}

func noControl(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// ValidAddress reports whether s is a bare e-mail address (no name, no
// line break).
func ValidAddress(s string) bool {
	if s == "" || len(s) > 254 || !noControl(s) {
		return false
	}
	a, err := mail.ParseAddress(s)
	return err == nil && a.Name == "" && a.Address == s
}

func validate(st Settings, password *string) FieldErrors {
	fe := FieldErrors{}
	if st.Host != "" && !validHost(st.Host) {
		fe["host"] = "invalid"
	}
	if st.Port < 1 || st.Port > 65535 {
		fe["port"] = "invalid"
	}
	if !slices.Contains([]string{StartTLS, TLS, None}, st.Security) {
		fe["security"] = "invalid"
	}
	if len(st.Username) > 256 || !noControl(st.Username) {
		fe["username"] = "invalid"
	}
	if password != nil && (len(*password) > 512 || strings.ContainsAny(*password, "\r\n\x00")) {
		fe["password"] = "invalid"
	}
	if st.From != "" && !ValidAddress(st.From) {
		fe["from"] = "invalid"
	}
	if st.Host != "" && st.From == "" {
		fe["from"] = "required"
	}
	if len(st.FromName) > 100 || !noControl(st.FromName) {
		fe["from_name"] = "invalid"
	}
	if st.Username != "" && !st.PasswordSet {
		fe["password"] = "required"
	}
	if st.Security == None && st.Username != "" && st.Host != "" && !loopback(st.Host) {
		fe["security"] = "auth_requires_tls"
	}
	return fe
}

// Send sends a message, and records the result as the status of the
// settings.
func (s *Service) Send(ctx context.Context, m Message) error {
	st, err := read(ctx, s.pool)
	if err != nil {
		return err
	}
	if !st.Configured {
		return ErrNotConfigured
	}
	err = s.send(ctx, st, m)
	s.record(ctx, err)
	return err
}

// Test sends a test message to an address; the result is audited.
func (s *Service) Test(ctx context.Context, to string) error {
	if !ValidAddress(to) {
		return FieldErrors{"to": "invalid"}
	}
	st, err := read(ctx, s.pool)
	if err != nil {
		return err
	}
	if !st.Configured {
		return ErrNotConfigured
	}
	actor := audit.ActorFrom(ctx).Name
	body := fmt.Sprintf("Cet e-mail confirme que LibreDS peut envoyer des messages.\n\n"+
		"Serveur : %s, port %d (%s)\nExpéditeur : %s\nEnvoyé depuis la console par %s le %s.\n",
		st.Host, st.Port, securityLabel(st.Security), st.From, actor, s.now().Format("02/01/2006 à 15:04 MST"))
	sendErr := s.send(ctx, st, Message{To: []string{to}, Subject: "LibreDS : e-mail de test", Text: body})
	s.record(ctx, sendErr)
	e := audit.Entry{Action: "smtp.test", TargetType: "settings", TargetName: "smtp", Details: map[string]string{"to": to}}
	if sendErr != nil {
		e.Outcome = audit.Failure
		e.Details = map[string]string{"to": to, "error": errorCode(sendErr)}
	}
	if err := audit.Record(ctx, s.pool, e); err != nil {
		return err //nolint:wrapcheck // wrapped by audit.
	}
	return sendErr
}

func securityLabel(sec string) string {
	switch sec {
	case StartTLS:
		return "STARTTLS"
	case TLS:
		return "TLS"
	default:
		return "sans chiffrement"
	}
}

func errorCode(err error) string {
	var se *SendError
	if errors.As(err, &se) {
		return se.Code
	}
	return "failed"
}

// record keeps the result of a send: the status shown in the console.
func (s *Service) record(ctx context.Context, sendErr error) {
	status, msg := StatusOK, ""
	if sendErr != nil {
		status = StatusFailed
		msg = sendErr.Error()
		var se *SendError
		if errors.As(sendErr, &se) {
			msg = se.Err.Error()
		}
		if len(msg) > 500 {
			msg = msg[:500]
		}
		msg = strings.ToValidUTF8(msg, "")
	}
	_, _ = s.pool.Exec(ctx, `UPDATE smtp_settings SET status = $1, last_error = $2, checked_at = now()`, status, msg)
}

func (s *Service) send(ctx context.Context, st stored, m Message) error {
	if len(m.To) == 0 || len(m.To) > maxRcpt {
		return fail("rejected", errors.New("no or too many recipients"))
	}
	for _, to := range m.To {
		if !ValidAddress(to) {
			return fail("rejected", fmt.Errorf("invalid recipient %q", to))
		}
	}
	var password string
	if len(st.password) > 0 {
		p, err := s.box.Open(st.password, []byte(passwordAD))
		if err != nil {
			return fmt.Errorf("open SMTP password: %w", err)
		}
		password = string(p)
	}
	data, err := s.compose(st.Settings, m)
	if err != nil {
		return fail("failed", err)
	}

	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	addr := net.JoinHostPort(strings.Trim(st.Host, "[]"), strconv.Itoa(st.Port))
	tlsCfg := &tls.Config{ServerName: strings.Trim(st.Host, "[]"), MinVersion: tls.VersionTLS12, RootCAs: s.RootCAs}
	d := &net.Dialer{Timeout: dialTimeout}
	var conn net.Conn
	if st.Security == TLS {
		td := &tls.Dialer{NetDialer: d, Config: tlsCfg}
		conn, err = td.DialContext(ctx, "tcp", addr)
		if err != nil {
			var nerr net.Error
			if errors.As(err, &nerr) || isDialError(err) {
				return fail("unreachable", err)
			}
			return fail("tls", err)
		}
	} else if conn, err = d.DialContext(ctx, "tcp", addr); err != nil {
		return fail("unreachable", err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, st.Host)
	if err != nil {
		return fail("unreachable", err)
	}
	defer c.Close()
	if err := c.Hello(helloName()); err != nil {
		return fail("failed", err)
	}
	if st.Security == StartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fail("tls", errors.New("the server does not offer STARTTLS"))
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return fail("tls", err)
		}
	}
	if st.Username != "" {
		ok, mechs := c.Extension("AUTH")
		if !ok {
			return fail("auth", errors.New("the server does not offer authentication"))
		}
		var a smtp.Auth
		switch fields := strings.Fields(strings.ToUpper(mechs)); {
		case slices.Contains(fields, "PLAIN"):
			a = smtp.PlainAuth("", st.Username, password, st.Host)
		case slices.Contains(fields, "LOGIN"):
			a = &loginAuth{user: st.Username, pass: password, host: st.Host}
		default:
			return fail("auth", fmt.Errorf("no supported mechanism among %q", mechs))
		}
		if err := c.Auth(a); err != nil {
			return fail("auth", err)
		}
	}
	if err := c.Mail(st.From); err != nil {
		return fail("rejected", err)
	}
	for _, to := range m.To {
		if err := c.Rcpt(to); err != nil {
			return fail("rejected", err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fail("rejected", err)
	}
	if _, err := w.Write(data); err != nil {
		return fail("failed", err)
	}
	if err := w.Close(); err != nil {
		return fail("rejected", err)
	}
	_ = c.Quit()
	return nil
}

func isDialError(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

func helloName() string {
	return "libreds.localdomain"
}

// compose writes the message: UTF-8 text, quoted-printable.
func (s *Service) compose(st Settings, m Message) ([]byte, error) {
	if !noControl(m.Subject) || !utf8.ValidString(m.Subject) || !utf8.ValidString(m.Text) {
		return nil, errors.New("invalid subject or text")
	}
	var b bytes.Buffer
	h := textproto.MIMEHeader{}
	from := mail.Address{Name: st.FromName, Address: st.From}
	h.Set("From", from.String())
	h.Set("To", strings.Join(m.To, ", "))
	h.Set("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	h.Set("Date", s.now().Format(time.RFC1123Z))
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	domain := st.From[strings.LastIndexByte(st.From, '@')+1:]
	h.Set("Message-Id", "<"+hex.EncodeToString(id)+"@"+domain+">")
	h.Set("Mime-Version", "1.0")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Transfer-Encoding", "quoted-printable")
	h.Set("Auto-Submitted", "auto-generated")
	for _, k := range []string{"From", "To", "Subject", "Date", "Message-Id", "Mime-Version", "Content-Type", "Content-Transfer-Encoding", "Auto-Submitted"} {
		fmt.Fprintf(&b, "%s: %s\r\n", k, h.Get(k))
	}
	b.WriteString("\r\n")
	text := strings.ReplaceAll(m.Text, "\r\n", "\n")
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(text)); err != nil {
		return nil, fmt.Errorf("encode text: %w", err)
	}
	if err := qp.Close(); err != nil {
		return nil, fmt.Errorf("encode text: %w", err)
	}
	return b.Bytes(), nil
}

// loginAuth is the LOGIN mechanism (servers without PLAIN), over TLS
// only, like smtp.PlainAuth.
type loginAuth struct {
	user, pass, host string
	step             int
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS && !loopback(server.Name) {
		return "", nil, errors.New("unencrypted connection")
	}
	if server.Name != a.host {
		return "", nil, errors.New("wrong host name")
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	switch a.step {
	case 1:
		return []byte(a.user), nil
	case 2:
		return []byte(a.pass), nil
	default:
		return nil, fmt.Errorf("unexpected server challenge %q", fromServer)
	}
}
