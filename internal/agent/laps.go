package agent

import (
	"context"
	"crypto/rand"
	"math/big"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
)

// AdminPasswordSetter is a System that can change the password of the
// local administrator account (LAPS): the built-in Administrator on
// Windows, root on Linux.
type AdminPasswordSetter interface {
	// SetAdminPassword sets the password and returns the account's name.
	SetAdminPassword(ctx context.Context, password string) (account string, err error)
}

// LAPSPending is a password the console has not acknowledged yet. It is
// kept in the state (readable by administrators only) so that it is never
// lost: the computer would then have a password nobody knows.
type LAPSPending struct {
	Nonce    string    `json:"nonce"`
	Account  string    `json:"account,omitempty"`
	Password string    `json:"password"`
	SetAt    time.Time `json:"set_at,omitzero"`
	// Applied: the password was set. A pending password saved but not
	// applied (the agent stopped in between) is set again.
	Applied bool `json:"applied"`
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
		c, err := pick(set)
		if err != nil {
			return "", err
		}
		b[i] = c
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

func (a *Agent) lapsSetter() (AdminPasswordSetter, bool) {
	s, ok := a.System.(AdminPasswordSetter)
	return s, ok
}

// lapsReport is what the next sync reports: the pending password (set
// again first if the agent stopped before setting it) or a failure.
func (a *Agent) lapsReport(ctx context.Context) *agentproto.LAPSReport {
	p := a.state.LAPSPending
	if p != nil && !p.Applied {
		a.applyPending(ctx)
		p = a.state.LAPSPending
	}
	if p != nil {
		return &agentproto.LAPSReport{Nonce: p.Nonce, Account: p.Account, Password: p.Password, SetAt: p.SetAt.UTC().Format(time.RFC3339)}
	}
	return a.lapsFailure
}

// lapsAck forgets what the console stored.
func (a *Agent) lapsAck(nonce string) {
	if nonce == "" {
		return
	}
	if a.lapsFailure != nil && a.lapsFailure.Nonce == nonce {
		a.lapsFailure = nil
	}
	if p := a.state.LAPSPending; p != nil && p.Nonce == nonce && p.Applied {
		a.state.LAPSPending = nil
		if err := a.saveState(); err != nil {
			a.Log.Error("état non enregistré", "err", err)
		}
	}
}

// lapsRotate answers a request for a new password; it reports whether
// there is something to send at once.
func (a *Agent) lapsRotate(ctx context.Context, req *agentproto.LAPSRequest) bool {
	if _, ok := a.lapsSetter(); !ok || req == nil || req.Nonce == "" || a.state.LAPSPending != nil || req.Nonce == a.state.LAPSDone ||
		(a.lapsFailure != nil && a.lapsFailure.Nonce == req.Nonce) {
		return false
	}
	pw, err := GeneratePassword()
	if err != nil {
		a.lapsFailure = &agentproto.LAPSReport{Nonce: req.Nonce, Error: "génération du mot de passe : " + err.Error()}
		return true
	}
	// Saved before it is set: never a password set that nobody knows.
	a.state.LAPSPending = &LAPSPending{Nonce: req.Nonce, Password: pw}
	a.state.LAPSDone = req.Nonce
	if err := a.saveState(); err != nil {
		a.state.LAPSPending = nil
		a.lapsFailure = &agentproto.LAPSReport{Nonce: req.Nonce, Error: "état non enregistré : " + err.Error()}
		return true
	}
	a.applyPending(ctx)
	return true
}

// applyPending sets the pending password; on failure it becomes a
// failure report.
func (a *Agent) applyPending(ctx context.Context) {
	p := a.state.LAPSPending
	setter, ok := a.lapsSetter()
	if !ok {
		a.state.LAPSPending = nil
		_ = a.saveState()
		return
	}
	account, err := setter.SetAdminPassword(ctx, p.Password)
	if err != nil {
		a.Log.Error("mot de passe de l'administrateur local non changé", "err", err)
		a.state.LAPSPending = nil
		a.lapsFailure = &agentproto.LAPSReport{Nonce: p.Nonce, Error: err.Error()}
	} else {
		p.Account, p.SetAt, p.Applied = account, time.Now().UTC(), true
		a.Log.Info("mot de passe de l'administrateur local changé", "compte", account)
	}
	if err := a.saveState(); err != nil {
		a.Log.Error("état non enregistré", "err", err)
	}
}

// features lists what this agent supports.
func (a *Agent) features() []string {
	var f []string
	if _, ok := a.lapsSetter(); ok {
		f = append(f, agentproto.FeatureLAPS)
	}
	return f
}
