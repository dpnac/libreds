//go:build !linux && !windows

package piv

import "errors"

func openPCSC() (pcsc, error) {
	return nil, errors.New("cartes à puce non prises en charge par libreds-cli sur ce système : utilisez un poste Linux ou Windows")
}
