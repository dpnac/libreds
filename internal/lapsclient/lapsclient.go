// Package lapsclient is the agent side of LAPS, shared by libreds-agent and
// the libreds-dc companion: it answers the console's requests for a new
// local administrator password, keeps the password until the console has
// stored it, and reports it.
package lapsclient

import (
	"context"
	"crypto/rand"
	"log/slog"
	"math/big"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
)

// Pending is a password the console has not acknowledged yet. It is kept
// in the state file (readable by administrators only) so that it is never
// lost: the computer would then have a password nobody knows.
type Pending struct {
	Nonce    string    `json:"nonce"`
	Account  string    `json:"account,omitempty"`
	Password string    `json:"password"`
	SetAt    time.Time `json:"set_at,omitzero"`
	// Applied: the password was set. A pending password saved but not
	// applied (the agent stopped in between) is set again.
	Applied bool `json:"applied"`
}

// Setter sets the password of the local administrator account and returns
// the account's name.
type Setter func(ctx context.Context, password string) (account string, err error)

// Client answers the console. Pending and Done point into the caller's
// state, which Save writes (Done is the nonce of the last change asked, so
// that a request is never applied twice).
type Client struct {
	Pending **Pending
	Done    *string
	Set     Setter // nil: the system cannot change the password
	Save    func() error
	Log     *slog.Logger

	// failure is a failed change, reported until acknowledged.
	failure *agentproto.LAPSReport
}

// Supported tells whether the password can be changed.
func (c *Client) Supported() bool { return c != nil && c.Set != nil }

// Features lists what to announce to the console.
func (c *Client) Features() []string {
	if c.Supported() {
		return []string{agentproto.FeatureLAPS}
	}
	return nil
}

// Failure is the failure not acknowledged yet, if any.
func (c *Client) Failure() *agentproto.LAPSReport { return c.failure }

// Report is what the next request to the console carries: the pending
// password (set again first if the agent stopped before setting it) or a
// failure.
func (c *Client) Report(ctx context.Context) *agentproto.LAPSReport {
	p := *c.Pending
	if p != nil && !p.Applied {
		c.apply(ctx)
		p = *c.Pending
	}
	if p != nil {
		return &agentproto.LAPSReport{Nonce: p.Nonce, Account: p.Account, Password: p.Password, SetAt: p.SetAt.UTC().Format(time.RFC3339)}
	}
	return c.failure
}

// Ack forgets what the console stored.
func (c *Client) Ack(nonce string) {
	if nonce == "" {
		return
	}
	if c.failure != nil && c.failure.Nonce == nonce {
		c.failure = nil
	}
	if p := *c.Pending; p != nil && p.Nonce == nonce && p.Applied {
		*c.Pending = nil
		c.save()
	}
}

// Rotate answers a request for a new password; it reports whether there is
// something to send to the console at once.
func (c *Client) Rotate(ctx context.Context, req *agentproto.LAPSRequest) bool {
	if !c.Supported() || req == nil || req.Nonce == "" || *c.Pending != nil || req.Nonce == *c.Done ||
		(c.failure != nil && c.failure.Nonce == req.Nonce) {
		return false
	}
	pw, err := GeneratePassword()
	if err != nil {
		c.failure = &agentproto.LAPSReport{Nonce: req.Nonce, Error: "génération du mot de passe : " + err.Error()}
		return true
	}
	// Saved before it is set: never a password set that nobody knows.
	*c.Pending = &Pending{Nonce: req.Nonce, Password: pw}
	*c.Done = req.Nonce
	if err := c.Save(); err != nil {
		*c.Pending = nil
		c.failure = &agentproto.LAPSReport{Nonce: req.Nonce, Error: "état non enregistré : " + err.Error()}
		return true
	}
	c.apply(ctx)
	return true
}

// apply sets the pending password; on failure it becomes a failure report.
func (c *Client) apply(ctx context.Context) {
	p := *c.Pending
	if !c.Supported() {
		*c.Pending = nil
		c.save()
		return
	}
	account, err := c.Set(ctx, p.Password)
	if err != nil {
		c.Log.Error("mot de passe de l'administrateur local non changé", "err", err)
		*c.Pending = nil
		c.failure = &agentproto.LAPSReport{Nonce: p.Nonce, Error: err.Error()}
	} else {
		p.Account, p.SetAt, p.Applied = account, time.Now().UTC(), true
		c.Log.Info("mot de passe de l'administrateur local changé", "compte", account)
	}
	c.save()
}

func (c *Client) save() {
	if err := c.Save(); err != nil {
		c.Log.Error("état non enregistré", "err", err)
	}
}

// Password alphabet: no look-alike characters (0 O o, 1 l I), symbols
// that need no dead key on common keyboards.
const (
	pwLower   = "abcdefghijkmnpqrstuvwxyz"
	pwUpper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	pwDigits  = "23456789"
	pwSymbols = "-_.+!#%="
	pwLength  = 24
)

// GeneratePassword returns a random password with at least one lower
// case letter, upper case letter, digit and symbol (Windows complexity).
func GeneratePassword() (string, error) {
	classes := []string{pwLower, pwUpper, pwDigits, pwSymbols}
	all := strings.Join(classes, "")
	pick := func(set string) (byte, error) {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return 0, err //nolint:wrapcheck // crypto/rand.
		}
		return set[n.Int64()], nil
	}
	b := make([]byte, pwLength)
	for i := range b {
		set := all
		if i < len(classes) {
			set = classes[i]
		}
		ch, err := pick(set)
		if err != nil {
			return "", err
		}
		b[i] = ch
	}
	// Shuffle so that the classes are not always in front.
	for i := len(b) - 1; i > 0; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err //nolint:wrapcheck // crypto/rand.
		}
		j := n.Int64()
		b[i], b[j] = b[j], b[i]
	}
	return string(b), nil
}
