package linuxagent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/agent"
)

var _ agent.AdminPasswordSetter = (*Linux)(nil)

func TestSetAdminPassword(t *testing.T) {
	a := newTestAgent(t, &fakeRunner{})
	var gotInput, gotCmd string
	a.RunInput = func(_ context.Context, input []byte, name string, args ...string) ([]byte, error) {
		gotInput, gotCmd = string(input), strings.Join(append([]string{name}, args...), " ")
		return nil, nil
	}
	acct, err := a.SetAdminPassword(context.Background(), "Fictif-Mdp-0001")
	if err != nil || acct != "root" {
		t.Fatalf("SetAdminPassword = %q, %v", acct, err)
	}
	if gotInput != "root:Fictif-Mdp-0001\n" || strings.Contains(gotCmd, "Fictif") || !strings.HasPrefix(gotCmd, "chpasswd") {
		t.Fatalf("input %q, command %q", gotInput, gotCmd)
	}
	if _, err := a.SetAdminPassword(context.Background(), "a:b"); err == nil {
		t.Fatal("colon accepted")
	}
	a.RunInput = func(context.Context, []byte, string, ...string) ([]byte, error) {
		return nil, errors.New("échec fictif")
	}
	if _, err := a.SetAdminPassword(context.Background(), "Fictif-Mdp-0002"); err == nil || !strings.Contains(err.Error(), "chpasswd") {
		t.Fatalf("err = %v", err)
	}
}
