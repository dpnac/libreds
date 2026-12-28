// Package winagent is the Windows system of libreds-agent: it joins the
// computer to the Active Directory domain with the one-time password of
// an account LibreDS created (no administrator password on the
// computer), then applies the policy:
//
//   - sudo rules: members of the local Administrators group;
//   - access rules: who may open a session (the "Allow log on locally"
//     right, besides administrators and local accounts) and Remote
//     Desktop Users;
//   - name resolution of the domain on its controllers (NRPT rule) and
//     time on the domain hierarchy.
//
// The agent removes only the members it added itself. What touches
// Windows goes through Host, so that the logic is tested on any system.
package winagent

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/dpnac/libreds/internal/agent"
	"github.com/dpnac/libreds/internal/agentproto"
)

// Well-known SIDs.
const (
	SIDAdministrators     = "S-1-5-32-544"
	SIDRemoteDesktopUsers = "S-1-5-32-555"
	SIDBackupOperators    = "S-1-5-32-551"
	SIDLocalAccount       = "S-1-5-113"
	SIDSystem             = "S-1-5-18"
)

// logonRight is the user right the access rules drive.
const logonRight = "SeInteractiveLogonRight"

// managedCAs keys, in State.Managed, the root authorities the agent added.
const managedCAs = "trusted-ca"

// Keys of the smart card authority the agent added, in State.Managed.
const (
	managedSmartCardRoot   = "smartcard-root"
	managedSmartCardNTAuth = "smartcard-ntauth"
)

// CertStore is a certificate store of the computer.
type CertStore string

// Stores the agent writes: the trusted root authorities
// (LocalMachine\Root) and the authorities trusted to issue logon
// certificates (the enterprise NTAuth store, also filled from the
// directory by Windows).
const (
	StoreRoot   CertStore = "Root"
	StoreNTAuth CertStore = "NTAuth"
)

// nrptComment marks the NRPT rule of the agent.
const nrptComment = "LibreDS"

// ErrRestartRequired means the domain join completes at the next start.
var ErrRestartRequired = agent.ErrRestartRequired

// Runner runs a command and returns its combined output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// OSInfo describes the Windows edition.
type OSInfo struct {
	Product string // Windows 11 Pro
	Release string // 24H2
	Version string // 10.0.26100
	Build   string // 26100.2605
}

// Host is what the Windows system needs from Windows.
type Host interface {
	// ComputerName is the NetBIOS name of the computer.
	ComputerName() (string, error)
	OSInfo() OSInfo
	BootTime() time.Time
	// Join joins the domain ("domain\dc") with the password of the
	// computer account created beforehand (unsecured join, machine
	// password passed).
	Join(domain, password string) error
	// LookupSID returns the SID of an account ("DOMAIN\name").
	LookupSID(account string) (string, error)
	// AddMember adds a member (a SID) to a local group (a SID); added is
	// false when it was a member already.
	AddMember(group, member string) (added bool, err error)
	// RemoveMember removes a member; a missing member is no error.
	RemoveMember(group, member string) error
	// AddCertificate adds a certificate (DER) to one of the computer's
	// stores (StoreRoot, StoreNTAuth); added is false when it was there.
	AddCertificate(store CertStore, der []byte) (added bool, err error)
	// RemoveCertificate removes the certificate whose SHA-256 is sum (hex);
	// a missing one is no error.
	RemoveCertificate(store CertStore, sum string) error
	// PolicyString reads a string value under HKEY_LOCAL_MACHINE; ok is
	// false when it is absent.
	PolicyString(key, name string) (value string, ok bool, err error)
	// SetPolicyString writes a string value under HKEY_LOCAL_MACHINE,
	// creating the key.
	SetPolicyString(key, name, value string) error
	// DeletePolicyValue deletes a value; a missing one is no error.
	DeletePolicyValue(key, name string) error
	// SetBuiltinAdminPassword sets the password of the built-in
	// Administrator account (RID 500, whatever its name), enables it, and
	// returns its name.
	SetBuiltinAdminPassword(password string) (account string, err error)
}

// browserPolicies are the registry keys of the browsers' policies that
// take AuthServerAllowlist (Kerberos sign-in to the single sign-on).
var browserPolicies = []struct{ name, key string }{
	{"Edge", `SOFTWARE\Policies\Microsoft\Edge`},
	{"Chrome", `SOFTWARE\Policies\Google\Chrome`},
}

const authAllowlist = "AuthServerAllowlist"

// Windows is the agent.System of a Windows computer.
type Windows struct {
	Log  *slog.Logger
	Run  Runner
	Host Host
	// TempDir receives the files of secedit (the state directory).
	TempDir string
	// PrepareDir creates or secures the state directory (nil:
	// PrepareStateDir).
	PrepareDir func(dir string) ([]string, error)
	// Now is the clock (nil: time.Now).
	Now func() time.Time
	// Executable returns the agent's path (nil: os.Executable).
	Executable func() (string, error)
	// StartProcess starts update-run apart from the service (nil: a
	// detached process).
	StartProcess func(exe string, args ...string) error
}

func (w *Windows) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// Facts implements agent.System.
func (w *Windows) Facts(st *agent.State) agentproto.Facts {
	f := agentproto.Facts{Platform: agentproto.PlatformWindows, Arch: runtime.GOARCH, OSID: "windows", Addresses: addresses()}
	if name, err := w.Host.ComputerName(); err == nil {
		f.Hostname = strings.ToLower(name)
	}
	if st.Policy.Domain.Name != "" && f.Hostname != "" {
		f.FQDN = f.Hostname + "." + st.Policy.Domain.Name
	}
	o := w.Host.OSInfo()
	f.OS = strings.TrimSpace(o.Product + " " + o.Release)
	f.OSVersion, f.Kernel = o.Version, o.Build
	return f
}

func addresses() []string {
	out := []string{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, ad := range addrs {
			if ipn, ok := ad.(*net.IPNet); ok && ipn.IP.IsGlobalUnicast() {
				out = append(out, ipn.IP.String())
			}
		}
	}
	return out
}

// ProtectDir implements agent.System: see CreateStateDir.
func (w *Windows) ProtectDir(dir string) error { return w.CreateStateDir(dir) }

// CreateStateDir implements agent.StateDirCreator: the folders are
// created with SYSTEM and the Administrators only, owned by the
// Administrators; a folder another user made first is moved aside
// (PrepareStateDir).
func (w *Windows) CreateStateDir(dir string) error {
	prepare := w.PrepareDir
	if prepare == nil {
		prepare = PrepareStateDir
	}
	moved, err := prepare(dir)
	for _, m := range moved {
		w.Log.Warn("dossier non créé par un administrateur mis à l'écart : à examiner, puis supprimer", "dossier", m)
	}
	if err != nil {
		return fmt.Errorf("state directory: %w", err)
	}
	return nil
}

// Join implements agent.System: the domain resolved by its controllers,
// the clock on them, then the join with the one-time password.
func (w *Windows) Join(ctx context.Context, st *agent.State, o agent.JoinOptions) error {
	d := st.Policy.Domain
	if len(d.Controllers) == 0 {
		return errors.New("aucun contrôleur de domaine actif")
	}
	if st.OneTimePassword == "" {
		return errors.New("mot de passe à usage unique absent : supprimez cet ordinateur dans la console et réinscrivez-le")
	}
	name, err := w.Host.ComputerName()
	if err != nil {
		return fmt.Errorf("nom de l'ordinateur : %w", err)
	}
	if !strings.EqualFold(name, st.Computer) {
		return fmt.Errorf("l'ordinateur s'appelle %s, son compte %s : ne le renommez pas avant la jonction", name, st.Computer)
	}
	if !o.NoDNS {
		if err := w.applyNRPT(ctx, d); err != nil {
			return fmt.Errorf("DNS : %w", err)
		}
		st.ManageDNS = true
	}
	if !o.NoNTP {
		if err := w.syncTime(ctx, d); err != nil {
			return fmt.Errorf("horloge : %w", err)
		}
		st.ManageNTP = true
	}
	var last error
	for _, c := range d.Controllers {
		if err := w.Host.Join(d.Name+`\`+c.Hostname, st.OneTimePassword); err != nil {
			last = err
			w.Log.Warn("jonction refusée par un contrôleur", "contrôleur", c.Hostname, "err", err)
			continue
		}
		w.Log.Info("ordinateur joint au domaine : redémarrez-le pour terminer", "domaine", d.Name, "contrôleur", c.Hostname)
		return nil
	}
	return fmt.Errorf("jonction au domaine : %w", last)
}

// Apply implements agent.System. Right after the join only the clock
// changes source: the rest waits for the restart that completes it.
func (w *Windows) Apply(ctx context.Context, st *agent.State, p agentproto.Policy, first bool) error {
	if first {
		if st.ManageNTP {
			if _, err := w.Run(ctx, "w32tm", "/config", "/syncfromflags:domhier", "/update"); err != nil {
				return fmt.Errorf("horloge : %w", err)
			}
		}
		return nil
	}
	if !st.JoinedAt.IsZero() && w.Host.BootTime().Before(st.JoinedAt) {
		return ErrRestartRequired
	}
	if st.ManageDNS {
		if err := w.applyNRPT(ctx, p.Domain); err != nil {
			return fmt.Errorf("DNS : %w", err)
		}
	}
	if !st.PasswordRotated {
		// The machine password is still the one-time password the
		// console sent: replace it.
		if _, err := w.powershell(ctx, "Reset-ComputerMachinePassword -ErrorAction Stop"); err != nil {
			w.Log.Warn("mot de passe de l'ordinateur non renouvelé", "err", err)
		} else {
			st.PasswordRotated = true
			w.Log.Info("mot de passe de l'ordinateur renouvelé")
		}
	}
	if st.Managed == nil {
		st.Managed = map[string][]string{}
	}
	if err := w.applyTrust(st, p.TrustedCAs); err != nil {
		return fmt.Errorf("autorités de certification : %w", err)
	}
	if err := w.applySmartCard(st, p.SmartCard); err != nil {
		return fmt.Errorf("cartes à puce : %w", err)
	}
	if err := w.applyBrowsers(st, p.IntegratedAuthHosts); err != nil {
		return fmt.Errorf("navigateurs : %w", err)
	}
	nb := p.Domain.NetBIOS
	admins, err := w.sids(nb, sudoGroups(p))
	if err != nil {
		return err
	}
	elevated, err := w.elevations(st, nb, p)
	if err != nil {
		return err
	}
	admins = append(admins, elevated...)
	slices.Sort(admins)
	admins = slices.Compact(admins)
	login, err := w.sids(nb, p.LoginGroups)
	if err != nil {
		return err
	}
	if err := w.members(st, SIDAdministrators, admins); err != nil {
		return fmt.Errorf("groupe Administrateurs : %w", err)
	}
	if err := w.members(st, SIDRemoteDesktopUsers, login); err != nil {
		return fmt.Errorf("groupe Utilisateurs du Bureau à distance : %w", err)
	}
	if err := w.applyLogonRight(ctx, LogonSIDs(login)); err != nil {
		return fmt.Errorf("droit d'ouverture de session : %w", err)
	}
	return nil
}

// elevationsKey lists in State.Managed the accounts given the
// Administrators group by an elevation: "<SID> <end RFC 3339>".
const elevationsKey = "elevations"

// elevations resolves the accounts of the elevations in force and
// records when each one ends, for ExpireElevations.
func (w *Windows) elevations(st *agent.State, netbios string, p agentproto.Policy) ([]string, error) {
	until := map[string]time.Time{}
	for _, e := range agent.ActiveElevations(p, w.now()) {
		if !safeLogin(e.User) {
			continue
		}
		sid, err := w.Host.LookupSID(netbios + `\` + e.User)
		if err != nil {
			return nil, fmt.Errorf("compte %s\\%s introuvable : %w", netbios, e.User, err)
		}
		if e.Until.After(until[sid]) {
			until[sid] = e.Until
		}
	}
	sids, record := make([]string, 0, len(until)), make([]string, 0, len(until))
	for sid, u := range until {
		sids = append(sids, sid)
		record = append(record, sid+" "+u.Format(time.RFC3339))
	}
	slices.Sort(sids)
	slices.Sort(record)
	if len(record) == 0 {
		delete(st.Managed, elevationsKey)
	} else {
		st.Managed[elevationsKey] = record
	}
	return sids, nil
}

// safeLogin: the console sends logins of a-z, 0-9 and ._- only.
func safeLogin(l string) bool {
	return l != "" && l[0] != '-' && !strings.ContainsFunc(l, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && !strings.ContainsRune("._-", r)
	})
}

// AppliesElevations implements agent.ElevationSystem.
func (w *Windows) AppliesElevations() bool { return true }

// ExpireElevations implements agent.ElevationSystem: the accounts whose
// elevation ended leave the Administrators group, without asking the
// controllers anything (they may be out of reach too). The account keeps
// the rights of the session it has open until it logs off.
func (w *Windows) ExpireElevations(_ context.Context, st *agent.State, now time.Time) (bool, error) {
	record := st.Managed[elevationsKey]
	if len(record) == 0 {
		return false, nil
	}
	var keep []string
	changed := false
	defer func() {
		if !changed {
			return
		}
		if len(keep) == 0 {
			delete(st.Managed, elevationsKey)
		} else {
			st.Managed[elevationsKey] = keep
		}
	}()
	for i, r := range record {
		sid, end, _ := strings.Cut(r, " ")
		if t, err := time.Parse(time.RFC3339, end); err == nil && now.Before(t) {
			keep = append(keep, r)
			continue
		}
		if admins := st.Managed[SIDAdministrators]; slices.Contains(admins, sid) {
			if err := w.Host.RemoveMember(SIDAdministrators, sid); err != nil {
				keep = append(keep, record[i:]...)
				return changed, fmt.Errorf("retrait de %s du groupe Administrateurs : %w", sid, err)
			}
			if admins = slices.DeleteFunc(slices.Clone(admins), func(m string) bool { return m == sid }); len(admins) == 0 {
				delete(st.Managed, SIDAdministrators)
			} else {
				st.Managed[SIDAdministrators] = admins
			}
			w.Log.Info("élévation terminée : membre retiré du groupe Administrateurs", "membre", sid)
		}
		changed = true
	}
	return changed, nil
}

func sudoGroups(p agentproto.Policy) []string {
	out := make([]string, 0, len(p.Sudo))
	for _, g := range p.Sudo {
		out = append(out, g.Group)
	}
	return out
}

// sids resolves domain groups; one failure stops everything, so that a
// controller out of reach never takes rights away.
func (w *Windows) sids(netbios string, groups []string) ([]string, error) {
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		sid, err := w.Host.LookupSID(netbios + `\` + g)
		if err != nil {
			return nil, fmt.Errorf("groupe %s\\%s introuvable : %w", netbios, g, err)
		}
		out = append(out, sid)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// applyBrowsers lets Edge and Chrome send the session's Kerberos ticket
// to the single sign-on (AuthServerAllowlist): the names the agent adds
// are merged with those set otherwise (a GPO), and removed once they
// leave the policy.
func (w *Windows) applyBrowsers(st *agent.State, hosts []string) error {
	for _, b := range browserPolicies {
		managedKey := "allowlist:" + b.name
		cur, _, err := w.Host.PolicyString(b.key, authAllowlist)
		if err != nil {
			return fmt.Errorf("%s : %w", b.name, err)
		}
		list, mine := agent.MergeAllowlist(cur, hosts, st.Managed[managedKey])
		switch list {
		case cur:
		case "":
			if err := w.Host.DeletePolicyValue(b.key, authAllowlist); err != nil {
				return fmt.Errorf("%s : %w", b.name, err)
			}
			w.Log.Info("connexion Kerberos au SSO retirée", "navigateur", b.name)
		default:
			if err := w.Host.SetPolicyString(b.key, authAllowlist, list); err != nil {
				return fmt.Errorf("%s : %w", b.name, err)
			}
			w.Log.Info("connexion Kerberos au SSO autorisée", "navigateur", b.name, "noms", list)
		}
		if len(mine) == 0 {
			delete(st.Managed, managedKey)
		} else {
			st.Managed[managedKey] = mine
		}
	}
	return nil
}

// applyTrust adds the policy's root authorities and removes those the
// agent added before that are no longer in it. Authorities installed
// otherwise are left alone.
func (w *Windows) applyTrust(st *agent.State, pems []string) error {
	cas, err := agent.ParseTrustedCAs(pems)
	if err != nil {
		return err //nolint:wrapcheck // explicit.
	}
	return w.applyStore(st, managedCAs, StoreRoot, cas)
}

// applySmartCard trusts the smart card authority for logon: trusted root
// (the chains of the KDC and of the cards) and NTAuth (Windows accepts
// logon certificates only from the authorities there). Nil removes what
// the agent added.
func (w *Windows) applySmartCard(st *agent.State, p *agentproto.SmartCardPolicy) error {
	var cas []agent.TrustedCA
	if p != nil {
		var err error
		if cas, err = agent.ParseTrustedCAs([]string{p.CA}); err != nil {
			return err //nolint:wrapcheck // explicit.
		}
	}
	if err := w.applyStore(st, managedSmartCardRoot, StoreRoot, cas); err != nil {
		return err
	}
	return w.applyStore(st, managedSmartCardNTAuth, StoreNTAuth, cas)
}

// applyStore makes the certificates the agent added to a store (keyed by
// managedKey in State.Managed) the wanted ones.
func (w *Windows) applyStore(st *agent.State, managedKey string, store CertStore, cas []agent.TrustedCA) error {
	managed := slices.Clone(st.Managed[managedKey])
	want := make([]string, 0, len(cas))
	for _, c := range cas {
		want = append(want, c.SHA256)
		added, err := w.Host.AddCertificate(store, c.DER)
		if err != nil {
			return fmt.Errorf("ajout de %s (%s) : %w", c.Name, store, err)
		}
		if added {
			w.Log.Info("autorité de certification ajoutée", "magasin", string(store), "nom", c.Name, "sha256", c.SHA256)
			if !slices.Contains(managed, c.SHA256) {
				managed = append(managed, c.SHA256)
			}
		}
	}
	var keep []string
	for _, sum := range managed {
		if slices.Contains(want, sum) {
			keep = append(keep, sum)
			continue
		}
		if err := w.Host.RemoveCertificate(store, sum); err != nil {
			return fmt.Errorf("retrait de %s (%s) : %w", sum, store, err)
		}
		w.Log.Info("autorité de certification retirée", "magasin", string(store), "sha256", sum)
	}
	slices.Sort(keep)
	if len(keep) == 0 {
		delete(st.Managed, managedKey)
	} else {
		st.Managed[managedKey] = keep
	}
	return nil
}

// members makes the agent's members of a local group the wanted ones:
// it adds the missing ones and removes those it added before and that
// are no longer wanted. Members it did not add are left alone.
func (w *Windows) members(st *agent.State, group string, want []string) error {
	managed := st.Managed[group]
	var keep []string
	for _, m := range managed {
		if slices.Contains(want, m) {
			keep = append(keep, m)
			continue
		}
		if err := w.Host.RemoveMember(group, m); err != nil {
			return fmt.Errorf("retrait de %s : %w", m, err)
		}
		w.Log.Info("membre retiré d'un groupe local", "groupe", group, "membre", m)
	}
	for _, m := range want {
		if slices.Contains(keep, m) {
			continue
		}
		added, err := w.Host.AddMember(group, m)
		if err != nil {
			return fmt.Errorf("ajout de %s : %w", m, err)
		}
		if added {
			keep = append(keep, m)
			w.Log.Info("membre ajouté à un groupe local", "groupe", group, "membre", m)
		}
	}
	slices.Sort(keep)
	if len(keep) == 0 {
		delete(st.Managed, group)
	} else {
		st.Managed[group] = keep
	}
	return nil
}

// LogonSIDs is who may open a session: administrators, backup operators
// and local accounts, plus the groups of the access rules.
func LogonSIDs(login []string) []string {
	out := append([]string{SIDAdministrators, SIDBackupOperators, SIDLocalAccount}, login...)
	slices.Sort(out)
	return slices.Compact(out)
}

// applyLogonRight sets "Allow log on locally" with secedit when it
// differs (a local change is corrected at the next sync).
func (w *Windows) applyLogonRight(ctx context.Context, want []string) error {
	export := filepath.Join(w.TempDir, "rights-export.inf")
	defer os.Remove(export)
	if _, err := w.Run(ctx, "secedit", "/export", "/areas", "USER_RIGHTS", "/cfg", export, "/quiet"); err != nil {
		return err
	}
	data, err := os.ReadFile(export) //nolint:gosec // path in the state directory.
	if err != nil {
		return fmt.Errorf("read secedit export: %w", err)
	}
	if cur := ParseRight(DecodeINF(data), logonRight); slices.Equal(cur, want) {
		return nil
	}
	cfg := filepath.Join(w.TempDir, "rights.inf")
	db := filepath.Join(w.TempDir, "rights.sdb")
	defer os.Remove(cfg)
	defer os.Remove(db)
	if err := os.WriteFile(cfg, EncodeINF(RightsINF(map[string][]string{logonRight: want})), 0o600); err != nil {
		return fmt.Errorf("write secedit file: %w", err)
	}
	if _, err := w.Run(ctx, "secedit", "/configure", "/db", db, "/cfg", cfg, "/areas", "USER_RIGHTS", "/quiet"); err != nil {
		return err
	}
	w.Log.Info("droit d'ouverture de session appliqué", "comptes", strings.Join(want, ", "))
	return nil
}

// RightsINF is a secedit template setting user rights (SIDs).
func RightsINF(rights map[string][]string) string {
	var b strings.Builder
	b.WriteString("[Unicode]\r\nUnicode=yes\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n[Privilege Rights]\r\n")
	names := make([]string, 0, len(rights))
	for n := range rights {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		ids := make([]string, 0, len(rights[n]))
		for _, s := range rights[n] {
			ids = append(ids, "*"+s)
		}
		b.WriteString(n + " = " + strings.Join(ids, ",") + "\r\n")
	}
	return b.String()
}

// ParseRight reads a user right from a secedit export: SIDs (without
// the star) and names of accounts without one, sorted.
func ParseRight(inf, right string) []string {
	for _, line := range strings.Split(inf, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), right) {
			continue
		}
		var out []string
		for _, id := range strings.Split(v, ",") {
			if id = strings.TrimPrefix(strings.TrimSpace(id), "*"); id != "" {
				out = append(out, id)
			}
		}
		slices.Sort(out)
		return out
	}
	return []string{}
}

// EncodeINF encodes a template as secedit reads it: UTF-16LE with a BOM.
func EncodeINF(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 2, 2+2*len(u))
	out[0], out[1] = 0xff, 0xfe
	for _, c := range u {
		out = binary.LittleEndian.AppendUint16(out, c)
	}
	return out
}

// DecodeINF decodes a secedit export (UTF-16LE with a BOM, or ANSI).
func DecodeINF(b []byte) string {
	if len(b) < 2 || b[0] != 0xff || b[1] != 0xfe {
		return string(b)
	}
	b = b[2:]
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:]))
	}
	return string(utf16.Decode(u))
}

// ------------------------------------------------------------ DNS, time

// NRPTScript keeps one NRPT rule sending the domain's names to its
// controllers, like the routing domain of systemd-resolved on Linux.
func NRPTScript(d agentproto.Domain) (string, error) {
	if !validDNSName(d.Name) {
		return "", fmt.Errorf("nom de domaine non pris en charge : %q", d.Name)
	}
	var servers []string
	for _, c := range d.Controllers {
		a, err := netip.ParseAddr(c.Address)
		if err != nil {
			return "", fmt.Errorf("adresse de contrôleur invalide : %q", c.Address)
		}
		servers = append(servers, "'"+a.String()+"'")
	}
	if len(servers) == 0 {
		return "", errors.New("aucun contrôleur de domaine actif")
	}
	return `$ErrorActionPreference = 'Stop'
$ns = @('.` + d.Name + `', '` + d.Name + `')
$srv = @(` + strings.Join(servers, ", ") + `)
$r = @(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq '` + nrptComment + `' })
$same = $r.Count -eq 1 -and ((@($r[0].Namespace) | Sort-Object) -join ',') -eq (($ns | Sort-Object) -join ',') -and (@($r[0].NameServers) -join ',') -eq ($srv -join ',')
if (-not $same) {
  $r | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
  Add-DnsClientNrptRule -Namespace $ns -NameServers $srv -Comment '` + nrptComment + `' | Out-Null
  Clear-DnsClientCache
  'changed'
}
`, nil
}

func validDNSName(s string) bool {
	if s == "" || len(s) > 253 || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '.' {
			return false
		}
	}
	return true
}

func (w *Windows) applyNRPT(ctx context.Context, d agentproto.Domain) error {
	script, err := NRPTScript(d)
	if err != nil {
		return err
	}
	out, err := w.powershell(ctx, script)
	if err != nil {
		return err
	}
	if strings.Contains(string(out), "changed") {
		w.Log.Info("noms du domaine résolus par ses contrôleurs (NRPT)", "domaine", d.Name)
	}
	return nil
}

// syncTime sets the clock on the controllers before the join (Kerberos
// refuses a gap over 5 minutes); after it, Windows follows the domain
// hierarchy.
func (w *Windows) syncTime(ctx context.Context, d agentproto.Domain) error {
	var peers []string
	for _, c := range d.Controllers {
		a, err := netip.ParseAddr(c.Address)
		if err != nil {
			return fmt.Errorf("adresse de contrôleur invalide : %q", c.Address)
		}
		peers = append(peers, a.String()+",0x8")
	}
	if _, err := w.powershell(ctx, "Set-Service w32time -StartupType Automatic; Start-Service w32time"); err != nil {
		return err
	}
	if _, err := w.Run(ctx, "w32tm", "/config", "/manualpeerlist:"+strings.Join(peers, " "), "/syncfromflags:manual", "/update"); err != nil {
		return err
	}
	if _, err := w.Run(ctx, "w32tm", "/resync", "/force"); err != nil {
		w.Log.Warn("horloge non resynchronisée", "err", err)
	}
	return nil
}

// powershell runs a script with Windows PowerShell, passed encoded (no
// quoting issue).
func (w *Windows) powershell(ctx context.Context, script string) ([]byte, error) {
	return w.Run(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", EncodePowerShell(script))
}

// EncodePowerShell encodes a script for -EncodedCommand (UTF-16LE,
// base64).
func EncodePowerShell(script string) string {
	return base64.StdEncoding.EncodeToString(EncodeINF(script)[2:])
}

// ExecRunner runs commands for real.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() //nolint:gosec // G204: fixed system tools.
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 500 {
			msg = msg[len(msg)-500:]
		}
		return out, fmt.Errorf("%s: %w: %s", name, err, msg)
	}
	return out, nil
}

// StateDir is where the agent keeps its state on Windows.
func StateDir() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "LibreDS", "agent")
}

// New returns the Windows system.
func New(log *slog.Logger) *Windows {
	return &Windows{Log: log, Run: ExecRunner, Host: systemHost{}, TempDir: StateDir()}
}

// SetAdminPassword implements agent.AdminPasswordSetter: the built-in
// Administrator account (LAPS).
func (w *Windows) SetAdminPassword(_ context.Context, password string) (string, error) {
	name, err := w.Host.SetBuiltinAdminPassword(password)
	if err != nil {
		return "", fmt.Errorf("compte Administrateur intégré : %w", err)
	}
	return name, nil
}
