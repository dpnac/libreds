package dcagent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Domain accounts reach the controller's PAM through pam_winbind
// (libpam-winbind, recommended by samba-ad-dc): out of the box every
// account of the domain authenticates there (SSH included, port
// forwarding too) while Samba gives it /bin/false and no home directory.
// The companion keeps the sessions to Domain Admins, with a shell and a
// home directory created at the first logon.

const adminLogonShell = "/bin/bash"

// ensureAdminLogon applies the above; it reports whether smb.conf changed
// (Samba then restarts). Choices already made by the administrator
// (require_membership_of, template shell) are kept.
func (a *Agent) ensureAdminLogon(ctx context.Context, l *log) (bool, error) {
	if a.Paths.PamWinbindConf == "" {
		return false, nil
	}
	conf, err := a.readSmbGlobal()
	if err != nil {
		return false, err
	}
	workgroup := conf.params["workgroup"]
	if workgroup == "" {
		l.printf("%s : workgroup absent, sessions des comptes du domaine inchangées", a.Paths.SambaConf)
		return false, nil
	}
	// The restriction comes first: a shell without it would open the
	// controller to every account of the domain.
	if err := a.ensureWinbindMembership(l, workgroup+`\Domain Admins`); err != nil {
		return false, err
	}
	a.ensureMkhomedir(ctx, l)
	if _, ok := conf.params["templateshell"]; ok {
		return false, nil
	}
	if err := a.addSmbGlobal(l, conf, "template shell = "+adminLogonShell); err != nil {
		return false, err
	}
	l.printf("%s : les administrateurs du domaine ouvrent une session avec %s (template shell)", a.Paths.SambaConf, adminLogonShell)
	return true, nil
}

// ensureWinbindMembership sets require_membership_of in the [global]
// section of pam_winbind.conf unless it is set already.
func (a *Agent) ensureWinbindMembership(l *log, group string) error {
	path := a.Paths.PamWinbindConf
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("lire %s : %w", path, err)
	}
	lines := []string{}
	if len(data) > 0 {
		lines = strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	}
	global, section := -1, ""
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			section = strings.ToLower(strings.Trim(t, "[] "))
			if section == "global" {
				global = i
			}
			continue
		}
		if section == "global" && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, ";") {
			if k, v, ok := strings.Cut(t, "="); ok && strings.TrimSpace(k) == "require_membership_of" && strings.TrimSpace(v) != "" {
				return nil
			}
		}
	}
	add := []string{
		"# libreds-dc: only the members of Domain Admins open a session on the controllers.",
		"require_membership_of = " + group,
	}
	var out []string
	if global < 0 {
		out = append(append(lines, "[global]"), add...)
	} else {
		out = append(append(append([]string{}, lines[:global+1]...), add...), lines[global+1:]...)
	}
	if err := backup(l, path); err != nil {
		return err
	}
	if err := writeFile(path, []byte(strings.Join(out, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	l.printf("%s : seuls les membres de %s ouvrent une session sur ce contrôleur (require_membership_of)", path, group)
	return nil
}

// ensureMkhomedir enables pam_mkhomedir (Debian's pam-auth-update) so a
// home directory is created at the first logon. A failure is only logged:
// the sessions work without it, from /.
func (a *Agent) ensureMkhomedir(ctx context.Context, l *log) {
	if a.Paths.PamConfigs == "" || !exists(filepath.Join(a.Paths.PamConfigs, "mkhomedir")) {
		return
	}
	if data, err := os.ReadFile(a.Paths.PamSession); err == nil && strings.Contains(string(data), "pam_mkhomedir") {
		return
	}
	if _, err := a.run(ctx, l, nil, "pam-auth-update", "--enable", "mkhomedir"); err != nil {
		l.printf("Attention : dossiers personnels non créés à la connexion (pam-auth-update --enable mkhomedir : %v)", err)
		return
	}
	l.printf("PAM : le dossier personnel est créé à la première connexion (pam_mkhomedir)")
}
