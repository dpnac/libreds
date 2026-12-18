//go:build !windows && !((linux || darwin) && (amd64 || arm64))

package main

import (
	"errors"

	"github.com/dpnac/libreds/internal/scenroll"
)

func openToken(string, string) (scenroll.Token, func(), error) {
	return nil, nil, errors.New("tokens non PIV non pris en charge sur ce système")
}
