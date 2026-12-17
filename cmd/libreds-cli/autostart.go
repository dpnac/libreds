package main

import (
	"errors"
	"fmt"
	"os"
)

// removeIfThere removes a file; "" when it was not there.
func removeIfThere(path string) (string, error) {
	err := os.Remove(path)
	switch {
	case err == nil:
		return path, nil
	case errors.Is(err, os.ErrNotExist):
		return "", nil
	}
	return "", fmt.Errorf("retirer %s : %w", path, err)
}
