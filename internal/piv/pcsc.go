package piv

import (
	"errors"
	"fmt"
	"strings"
)

// ErrNoReader is returned when no smart card reader is connected.
var ErrNoReader = errors.New("aucun lecteur de carte à puce ni clé PIV trouvé")

// pcsc is the PC/SC service of the platform (pcscd, winscard.dll).
type pcsc interface {
	readers() ([]string, error)
	// connect opens the card in a reader and holds a transaction until
	// Close; Close resets the card (PIN and management key forgotten).
	connect(reader string) (Transport, error)
	release() error
}

// Readers lists the PC/SC readers.
func Readers() ([]string, error) {
	p, err := openPCSC()
	if err != nil {
		return nil, err
	}
	defer p.release() //nolint:errcheck // nothing to do.
	return p.readers()
}

// Open opens the PIV application of the card in reader; with reader
// "", the only reader holding a PIV card (or the one whose name
// contains "yubico" or "nitrokey" first).
func Open(reader string) (*Card, error) {
	p, err := openPCSC()
	if err != nil {
		return nil, err
	}
	names, err := p.readers()
	if err != nil {
		_ = p.release()
		return nil, err
	}
	if len(names) == 0 {
		_ = p.release()
		return nil, ErrNoReader
	}
	var candidates []string
	for _, n := range names {
		if reader == "" || strings.Contains(strings.ToLower(n), strings.ToLower(reader)) {
			candidates = append(candidates, n)
		}
	}
	if len(candidates) == 0 {
		_ = p.release()
		return nil, fmt.Errorf("lecteur %q introuvable (présents : %s)", reader, strings.Join(names, ", "))
	}
	var errs []error
	for _, n := range candidates {
		t, err := p.connect(n)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s : %w", n, err))
			continue
		}
		c, err := New(&owned{Transport: t, p: p})
		if err != nil {
			_ = t.Close()
			errs = append(errs, fmt.Errorf("%s : %w", n, err))
			continue
		}
		c.Reader = n
		return c, nil
	}
	_ = p.release()
	return nil, fmt.Errorf("aucune carte PIV utilisable : %w", errors.Join(errs...))
}

// owned closes the PC/SC context with the card.
type owned struct {
	Transport
	p pcsc
}

func (o *owned) Close() error {
	err := o.Transport.Close()
	return errors.Join(err, o.p.release())
}
