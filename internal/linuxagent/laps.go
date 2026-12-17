package linuxagent

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// SetAdminPassword implements agent.AdminPasswordSetter: the password of
// root, given to chpasswd on its standard input (never on the command
// line, which every local user can read).
func (a *Linux) SetAdminPassword(ctx context.Context, password string) (string, error) {
	if password == "" || strings.ContainsAny(password, ":\n\r") {
		return "", errors.New("mot de passe invalide pour chpasswd")
	}
	args := []string{}
	if a.Root != "" {
		args = append(args, "--root", a.Root)
	}
	if _, err := a.RunInput(ctx, []byte("root:"+password+"\n"), "chpasswd", args...); err != nil {
		return "", fmt.Errorf("chpasswd : %w", err)
	}
	return "root", nil
}
