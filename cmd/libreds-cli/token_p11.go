//go:build (linux || darwin) && (amd64 || arm64)

package main

import (
	"github.com/dpnac/libreds/internal/p11"
	"github.com/dpnac/libreds/internal/scenroll"
)

// openToken opens the token through a PKCS#11 module (the one given, or
// p11-kit's proxy, or OpenSC).
func openToken(reader, module string) (scenroll.Token, func(), error) {
	var m *p11.Module
	var err error
	if module != "" {
		m, err = p11.Load(module)
	} else {
		m, err = p11.LoadDefault()
	}
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // messages for the user.
	}
	slot, err := m.Find(reader)
	if err != nil {
		_ = m.Close()
		return nil, nil, err //nolint:wrapcheck // messages for the user.
	}
	t, err := m.Open(slot)
	if err != nil {
		_ = m.Close()
		return nil, nil, err //nolint:wrapcheck // messages for the user.
	}
	return t, func() { _ = t.Close(); _ = m.Close() }, nil
}
