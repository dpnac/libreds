//go:build windows

package main

import (
	"errors"

	"github.com/dpnac/libreds/internal/scenroll"
	"github.com/dpnac/libreds/internal/winsc"
)

// openToken opens the token through Windows' smart card key storage
// provider (the token's minidriver).
func openToken(reader, module string) (scenroll.Token, func(), error) {
	if module != "" {
		return nil, nil, errors.New("--module ne sert pas sous Windows : le pilote de carte installé est utilisé")
	}
	t, err := winsc.Open(reader)
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // messages for the user.
	}
	return t, func() { _ = t.Close() }, nil
}
