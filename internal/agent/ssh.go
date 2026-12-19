package agent

import (
	"context"

	"github.com/dpnac/libreds/internal/agentproto"
)

// SSHKeysSystem is a System that writes the SSH public keys of directory
// accounts where its SSH server reads them (Policy.SSHKeys, Linux).
type SSHKeysSystem interface {
	WritesSSHKeys() bool
}

// SSHHostSystem is a System whose SSH server takes part in the SSH
// certificate authority (Linux).
type SSHHostSystem interface {
	// SSHHostKey returns the host key and its current certificate; false
	// when there is no SSH server or key.
	SSHHostKey() (agentproto.SSHHost, bool)
	// InstallSSHHostCertificate installs a new host certificate.
	InstallSSHHostCertificate(ctx context.Context, st *State, cert string) error
}

// sshHost returns what the agent sends for the host certificate, nil when
// the authority is off or the system has no SSH server.
func (a *Agent) sshHost() *agentproto.SSHHost {
	s, ok := a.System.(SSHHostSystem)
	if !ok || !a.state.Joined || a.state.Policy.SSH == nil {
		return nil
	}
	h, ok := s.SSHHostKey()
	if !ok {
		return nil
	}
	return &h
}

// installSSHHostCertificate installs the certificate the console sent.
func (a *Agent) installSSHHostCertificate(ctx context.Context, cert string) {
	s, ok := a.System.(SSHHostSystem)
	if cert == "" || !ok || !a.state.Joined {
		return
	}
	if err := s.InstallSSHHostCertificate(ctx, &a.state, cert); err != nil {
		a.Log.Error("certificat d'hôte SSH non installé", "err", err)
		return
	}
	a.Log.Info("certificat d'hôte SSH installé")
}
