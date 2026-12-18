package smartcard

import (
	"context"
	"crypto/sha256"
	"fmt"
	"sync"
)

// Publisher writes the authority and its revocation list in the
// directory (samba.Directory).
type Publisher interface {
	PublishCertificationAuthority(ctx context.Context, name string, der []byte) error
	PublishRevocationList(ctx context.Context, folder, name string, der []byte) error
}

// published remembers what was written, to skip the directory when
// nothing changed.
type published struct {
	mu      sync.Mutex
	ca, crl [32]byte
}

// Publish writes the authority (trusted root, NTAuth, AIA) and the current
// revocation list (CDP) in the directory, where domain members read them.
// Nothing while smart cards are disabled.
func (s *Service) Publish(ctx context.Context) error {
	st, _, err := readSettings(ctx, s.pool)
	if err != nil || !st.Enabled || st.CA == "" || s.Publisher == nil {
		return err
	}
	ca, err := s.CACertificate(ctx)
	if err != nil {
		return err
	}
	crl, err := s.CRL(ctx)
	if err != nil {
		return err
	}
	s.pub.mu.Lock()
	defer s.pub.mu.Unlock()
	caSum, crlSum := sha256.Sum256(ca), sha256.Sum256(crl)
	if caSum == s.pub.ca && crlSum == s.pub.crl {
		return nil
	}
	p, err := s.Publisher(ctx)
	if err != nil {
		return err
	}
	if caSum != s.pub.ca {
		if err := p.PublishCertificationAuthority(ctx, CAName, ca); err != nil {
			return fmt.Errorf("publish smart card CA: %w", err)
		}
		s.pub.ca = caSum
	}
	if err := p.PublishRevocationList(ctx, "LibreDS", CAName, crl); err != nil {
		return fmt.Errorf("publish smart card CRL: %w", err)
	}
	s.pub.crl = crlSum
	return nil
}
