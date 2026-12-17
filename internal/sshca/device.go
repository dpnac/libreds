package sshca

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
)

// Sign-in of libreds-cli (device authorization, RFC 8628 style): the
// command sends its public key and gets a code to approve in Mon espace,
// then polls with a secret until the certificate is ready.

const (
	// DeviceTTL is how long a code may be approved.
	DeviceTTL = 10 * time.Minute
	// DeviceInterval is how often the command polls (seconds).
	DeviceInterval = 5
	// codeAlphabet has no vowels (no words) and no look-alikes.
	codeAlphabet   = "BCDFGHJKLMNPQRSTVWXZ"
	secretAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	maxClientName  = 64
	maxPending     = 1000
)

// Device flow errors.
var (
	// ErrPending: not approved yet.
	ErrPending = errors.New("sshca: authorization pending")
	// ErrDenied: the user refused.
	ErrDenied = errors.New("sshca: request denied")
	// ErrExpired: the code is unknown, expired or already used.
	ErrExpired = errors.New("sshca: code expired or unknown")
	// ErrBusy: too many pending requests.
	ErrBusy = errors.New("sshca: too many pending requests")
)

// DeviceStart is what the command gets to show the user.
type DeviceStart struct {
	DeviceCode string `json:"device_code"`
	UserCode   string `json:"user_code"`
	ExpiresIn  int    `json:"expires_in"`
	Interval   int    `json:"interval"`
}

// DeviceRequest is a pending request as the approval page shows it.
type DeviceRequest struct {
	UserCode    string    `json:"user_code"`
	ClientName  string    `json:"client_name"`
	ClientIP    string    `json:"client_ip"`
	KeyType     string    `json:"key_type"`
	Fingerprint string    `json:"fingerprint"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func randomFrom(n int, alphabet string) (string, error) {
	var b strings.Builder
	limit := big.NewInt(int64(len(alphabet)))
	for range n {
		i, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", fmt.Errorf("random: %w", err)
		}
		b.WriteByte(alphabet[i.Int64()])
	}
	return b.String(), nil
}

// NormalizeCode upper-cases a user code and puts the dash back.
func NormalizeCode(code string) string {
	c := strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, strings.ToUpper(strings.TrimSpace(code)))
	if len(c) != 8 {
		return c
	}
	return c[:4] + "-" + c[4:]
}

func deviceHash(code string) []byte {
	h := sha256.Sum256([]byte(code))
	return h[:]
}

// StartDevice registers a request of libreds-cli.
func (s *Service) StartDevice(ctx context.Context, publicKey, clientName, clientIP string) (DeviceStart, error) {
	if _, err := ParsePublicKey(publicKey); err != nil {
		return DeviceStart{}, err
	}
	clientName = strings.TrimSpace(strings.ToValidUTF8(clientName, ""))
	if utf8.RuneCountInString(clientName) > maxClientName {
		clientName = string([]rune(clientName)[:maxClientName])
	}
	st, err := readSettings(ctx, s.pool)
	if err != nil {
		return DeviceStart{}, err
	}
	if !st.Enabled {
		return DeviceStart{}, ErrDisabled
	}
	id, err := randomFrom(16, secretAlphabet)
	if err != nil {
		return DeviceStart{}, err
	}
	secret, err := randomFrom(32, secretAlphabet)
	if err != nil {
		return DeviceStart{}, err
	}
	code, err := randomFrom(8, codeAlphabet)
	if err != nil {
		return DeviceStart{}, err
	}
	code = NormalizeCode(code)
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM ssh_device_requests WHERE expires_at < now() - interval '1 hour'`); err != nil {
			return fmt.Errorf("clean device requests: %w", err)
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM ssh_device_requests WHERE expires_at > now()`).Scan(&n); err != nil {
			return fmt.Errorf("count device requests: %w", err)
		}
		if n >= maxPending {
			return ErrBusy
		}
		_, err := tx.Exec(ctx, `INSERT INTO ssh_device_requests (id, device_hash, user_code, public_key, client_name, client_ip, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)`, id, deviceHash(secret), code, strings.TrimSpace(publicKey), clientName, clientIP, s.now().Add(DeviceTTL))
		if err != nil {
			return fmt.Errorf("store device request: %w", err)
		}
		return nil
	})
	if err != nil {
		return DeviceStart{}, err //nolint:wrapcheck // wrapped inside.
	}
	return DeviceStart{DeviceCode: "lds_ssh_" + secret, UserCode: code, ExpiresIn: int(DeviceTTL / time.Second), Interval: DeviceInterval}, nil
}

// lockPending returns a pending, unexpired request by its user code.
func (s *Service) lockPending(ctx context.Context, tx pgx.Tx, code string) (string, string, DeviceRequest, error) {
	var id, pub string
	var r DeviceRequest
	err := tx.QueryRow(ctx, `SELECT id, public_key, user_code, client_name, client_ip, created_at, expires_at FROM ssh_device_requests
WHERE user_code = $1 AND status = 'pending' AND expires_at > $2 FOR UPDATE`, NormalizeCode(code), s.now()).
		Scan(&id, &pub, &r.UserCode, &r.ClientName, &r.ClientIP, &r.CreatedAt, &r.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", r, ErrExpired
	}
	if err != nil {
		return "", "", r, fmt.Errorf("read device request: %w", err)
	}
	if k, err := ParsePublicKey(pub); err == nil {
		r.KeyType, r.Fingerprint = k.Type(), Fingerprint(k)
	}
	return id, pub, r, nil
}

// Device returns a pending request for the approval page.
func (s *Service) Device(ctx context.Context, code string) (DeviceRequest, error) {
	var out DeviceRequest
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		_, _, out, err = s.lockPending(ctx, tx, code)
		return err
	})
	return out, err //nolint:wrapcheck // wrapped inside.
}

// ApproveDevice signs the certificate for the user who approves; the
// command gets it at its next poll.
func (s *Service) ApproveDevice(ctx context.Context, code string, user UserRequest) (UserCert, error) {
	var out UserCert
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		id, pub, r, err := s.lockPending(ctx, tx, code)
		if err != nil {
			return err
		}
		user.PublicKey, user.Source, user.Client = pub, "cli", r.ClientName
		if out, err = s.signUser(ctx, tx, user); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE ssh_device_requests SET status = 'approved', login = $2, certificate = $3 WHERE id = $1`,
			id, strings.ToLower(user.Login), out.Certificate); err != nil {
			return fmt.Errorf("approve device request: %w", err)
		}
		return nil
	})
	return out, err //nolint:wrapcheck // wrapped inside.
}

// DenyDevice refuses a request.
func (s *Service) DenyDevice(ctx context.Context, code, userID, login string) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		id, _, r, err := s.lockPending(ctx, tx, code)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE ssh_device_requests SET status = 'denied', login = $2 WHERE id = $1`, id, strings.ToLower(login)); err != nil {
			return fmt.Errorf("deny device request: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "ssh.cli_denied", TargetType: "user", TargetID: userID, TargetName: strings.ToLower(login),
			Details: map[string]any{"client": r.ClientName, "fingerprint": r.Fingerprint}})
	})
}

// PollDevice returns the certificate once approved; it is given once.
func (s *Service) PollDevice(ctx context.Context, deviceCode string) (UserCert, error) {
	secret, ok := strings.CutPrefix(deviceCode, "lds_ssh_")
	if !ok || len(secret) != 32 {
		return UserCert{}, ErrExpired
	}
	var out UserCert
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var id, status, cert string
		var expires time.Time
		err := tx.QueryRow(ctx, `SELECT id, status, certificate, expires_at FROM ssh_device_requests WHERE device_hash = $1 FOR UPDATE`,
			deviceHash(secret)).Scan(&id, &status, &cert, &expires)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrExpired
		}
		if err != nil {
			return fmt.Errorf("read device request: %w", err)
		}
		switch {
		case status == "denied":
			return ErrDenied // the row goes with the expired ones
		case status == "pending" && !s.now().Before(expires):
			return ErrExpired
		case status == "pending":
			return ErrPending
		}
		if out, err = certInfo(cert); err != nil {
			return err
		}
		// Given once: the row goes.
		if _, err := tx.Exec(ctx, `DELETE FROM ssh_device_requests WHERE id = $1`, id); err != nil {
			return fmt.Errorf("delete device request: %w", err)
		}
		return nil
	})
	return out, err //nolint:wrapcheck // wrapped inside.
}
