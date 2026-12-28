// Package api serves the LibreDS REST API (documented in openapi.yaml) and
// the embedded web console.
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/adminlink"
	"github.com/dpnac/libreds/internal/apppass"
	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/autogroups"
	"github.com/dpnac/libreds/internal/backup"
	"github.com/dpnac/libreds/internal/branding"
	"github.com/dpnac/libreds/internal/compliance"
	"github.com/dpnac/libreds/internal/config"
	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/devices"
	"github.com/dpnac/libreds/internal/dirsvc"
	"github.com/dpnac/libreds/internal/elevation"
	"github.com/dpnac/libreds/internal/endpoints"
	"github.com/dpnac/libreds/internal/gelf"
	"github.com/dpnac/libreds/internal/health"
	"github.com/dpnac/libreds/internal/mail"
	"github.com/dpnac/libreds/internal/radius"
	"github.com/dpnac/libreds/internal/rbac"
	"github.com/dpnac/libreds/internal/replica"
	"github.com/dpnac/libreds/internal/secscore"
	"github.com/dpnac/libreds/internal/smartcard"
	"github.com/dpnac/libreds/internal/sshca"
	"github.com/dpnac/libreds/internal/sshkeys"
	"github.com/dpnac/libreds/internal/sso"
	"github.com/dpnac/libreds/internal/tasks"
	"github.com/dpnac/libreds/internal/updates"
	"github.com/dpnac/libreds/internal/upgrade"
	"github.com/dpnac/libreds/internal/webhooks"
)

// SessionCookie is the name of the console session cookie.
const SessionCookie = "libreds_session"

// Options configure a Server.
type Options struct {
	Config  config.Config
	Pool    *pgxpool.Pool
	Auth    *auth.Service
	DC      *dc.Service
	Dir     *dirsvc.Service
	Queue   *tasks.Queue
	Log     *slog.Logger
	Version string
	// Console holds the built web console (index.html at its root). Nil
	// serves a placeholder page.
	Console fs.FS
	// Links mirrors global administrators in the directory (optional).
	Links *adminlink.Linker
	// CAFingerprint is the SHA-256 (hex) of the internal CA that issued
	// the console certificate (automatic TLS); empty otherwise.
	CAFingerprint string
	// ConsoleCovers tells whether the console's own certificate, the one
	// the clients pinning the internal CA get, is valid for a host name
	// (nil: assumed).
	ConsoleCovers func(host string) bool
	// Replica, when set, makes this console relay the API to the
	// primary's (replica controller).
	Replica *replica.Mode
	// Endpoints manages the public endpoints' certificates.
	Endpoints *endpoints.Service
	// AppPasswords stores application passwords and the servers allowed
	// to check them.
	AppPasswords *apppass.Store
	// Devices manages the servers joined by libreds-agent and their rules.
	Devices *devices.Service
	// SSH is the SSH certificate authority.
	SSH *sshca.Service
	// SSHKeys keeps the SSH public keys of the accounts.
	SSHKeys *sshkeys.Store
	// Elevation keeps the temporary elevations.
	Elevation *elevation.Store
	// AutoGroups manages the members of groups from rules (nil: the
	// routes answer 404).
	AutoGroups *autogroups.Service
	// Webhooks sends the audit events to endpoints (nil: not offered).
	Webhooks *webhooks.Service
	// GELF exports the events to a GELF server (nil: not offered).
	GELF *gelf.Service
	// Health keeps the health alerts (nil: not offered).
	Health *health.Service
	// RADIUS configures FreeRADIUS on the controllers (nil: off).
	RADIUS *radius.Service
	// SmartCard is the smart card authority (nil: off).
	SmartCard *smartcard.Service
	// Mail sends e-mail through the SMTP server set in the console
	// (nil: the SMTP routes answer 404).
	Mail *mail.Service
	// Backups makes and keeps the encrypted backups (nil: the backup
	// routes answer 404).
	Backups *backup.Service
	// Updates tells whether a newer version is published (nil: off).
	Updates *updates.Checker
	// Upgrades installs the new versions (primary only; nil: the update
	// routes answer 404).
	Upgrades *upgrade.Service
	// Compliance: audit chain, retention, requests of the persons (nil:
	// not available).
	Compliance *compliance.Service
	// SecurityScore computes the security score (nil: none).
	SecurityScore *secscore.Service
	// AgentDir holds the agent installers and libreds-cli for Windows,
	// served by the console (default /usr/share/libreds/agent).
	AgentDir string
	// SSO manages the single sign-on (nil: not available).
	SSO *sso.Service
	// SSOProxy forwards the public OpenID Connect endpoints to Hydra
	// (nil: they answer 404).
	SSOProxy http.Handler
	// SSOHosts lists the names restricted to the single sign-on (endpoint
	// service "sso"); nil: none.
	SSOHosts func(context.Context) (map[string]bool, error)
	// CertificatePort is the port of the listener that asks browsers for
	// a client certificate (smart card sign-in); 0: none.
	CertificatePort int
}

// Server is the HTTP API.
type Server struct {
	cfg        config.Config
	pool       *pgxpool.Pool
	auth       *auth.Service
	dc         *dc.Service
	dir        *dirsvc.Service
	queue      *tasks.Queue
	ep         *endpoints.Service
	log        *slog.Logger
	version    string
	caSHA256   string
	covers     func(host string) bool
	links      *adminlink.Linker
	started    time.Time
	updates    *updates.Checker
	proxies    []netip.Prefix
	origins    map[string]bool
	authRate   *limiter
	apppass    *apppass.Store
	devices    *devices.Service
	ssh        *sshca.Service
	sshkeys    *sshkeys.Store
	elevation  *elevation.Store
	autogroups *autogroups.Service
	webhooks   *webhooks.Service
	gelf       *gelf.Service
	healthSvc  *health.Service
	radius     *radius.Service
	smartcard  *smartcard.Service
	mail       *mail.Service
	backup     *backup.Service
	upgrades   *upgrade.Service
	compliance *compliance.Service
	secscore   *secscore.Service
	agentMSI   *agentFile
	// cliWindows: libreds-cli for Windows, offered in Mon espace.
	cliWindows *agentFile
	sso        *sso.Service
	ssoProxy   http.Handler
	ssoHosts   *ssoHostCache
	certPort   int
	branding   *branding.Service
	// Failed directory-password checks, per account and address, and per
	// address (auth clients give the address of the person signing in).
	checkUserFail *limiter
	checkAddrFail *limiter
	console       *console
	// relay forwards the API to the primary (replica mode).
	relay atomic.Pointer[http.Handler]
	// relays: replicas whose console relays the API here.
	relays atomic.Pointer[relaySet]
}

// New builds a Server.
func New(o Options) (*Server, error) {
	s := &Server{
		cfg: o.Config, pool: o.Pool, auth: o.Auth, dc: o.DC, dir: o.Dir, queue: o.Queue, ep: o.Endpoints, log: o.Log, caSHA256: o.CAFingerprint, covers: o.ConsoleCovers, links: o.Links,
		version: o.Version, started: time.Now(), updates: o.Updates,
		origins:    map[string]bool{},
		authRate:   newLimiter(20, 10),
		apppass:    o.AppPasswords,
		devices:    o.Devices,
		ssh:        o.SSH,
		sshkeys:    o.SSHKeys,
		elevation:  o.Elevation,
		autogroups: o.AutoGroups,
		webhooks:   o.Webhooks,
		gelf:       o.GELF,
		healthSvc:  o.Health,
		radius:     o.RADIUS,
		mail:       o.Mail,
		backup:     o.Backups,
		upgrades:   o.Upgrades,
		compliance: o.Compliance,
		secscore:   o.SecurityScore,
		smartcard:  o.SmartCard,
		agentMSI:   newAgentFile(o.AgentDir, "libreds-agent-windows-amd64.msi"),
		cliWindows: newAgentFile(o.AgentDir, "libreds-cli-windows-amd64.exe"),
		sso:        o.SSO,
		ssoProxy:   o.SSOProxy,
		ssoHosts:   &ssoHostCache{load: o.SSOHosts},
		certPort:   o.CertificatePort,
		branding:   branding.New(o.Pool),

		// Directory password failures behind /auth/check: 5, then one a
		// minute per account and address (Dovecot's own delay after a
		// failure, up to 15 s, stays well below the former 6 a minute);
		// 30 a minute per address against password spraying.
		checkUserFail: newLimiter(1, 5),
		checkAddrFail: newLimiter(30, 30),
	}
	// The agents updating themselves download this installer.
	if s.devices != nil && s.devices.Installer == nil {
		s.devices.Installer = func() (string, int64, error) { return s.agentMSI.info() }
	}
	for _, p := range o.Config.HTTP.TrustedProxies {
		pfx, err := parsePrefix(p)
		if err != nil {
			return nil, err
		}
		s.proxies = append(s.proxies, pfx)
	}
	if u, err := url.Parse(o.Config.HTTP.PublicURL); err == nil && u.Host != "" {
		s.origins[u.Scheme+"://"+u.Host] = true
	}
	c, err := newConsole(o.Console)
	if err != nil {
		return nil, err
	}
	s.console = c
	if o.Replica != nil {
		if err := s.setReplica(o.Replica); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("http.trusted_proxies: %w", err)
		}
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("http.trusted_proxies: %w", err)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// access says who may call a route.
type access int

const (
	public     access = iota // anyone
	partial                  // a session at a stage listed in route.stages
	full                     // a fully signed-in session, plus route.perm if set
	controller               // a libreds-dc companion (bearer secret)
	authClient               // a server checking credentials (bearer token)
	device                   // a libreds-agent (bearer secret)
	user                     // a directory user's sign-in session, at a stage in route.userStages
)

type route struct {
	method string
	path   string // net/http pattern path, relative to /api/v1
	access access
	stages []auth.Stage // for partial
	// userStages: the stages of a directory user's session allowed (user).
	userStages []string
	perm       rbac.Permission // for full; empty means any signed-in admin
	limited    bool            // per-IP rate limit (credential endpoints)
	handler    func(w http.ResponseWriter, r *http.Request) error
}

// apiPrefix is the base path of every API route.
const apiPrefix = "/api/v1"

func (s *Server) routes() []route {
	enroll := []auth.Stage{auth.StageEnroll, auth.StageFull}
	return []route{
		{method: "GET", path: "/health", access: public, handler: s.health},
		{method: "GET", path: "/setup", access: public, handler: s.setupStatus},
		{method: "POST", path: "/setup", access: public, limited: true, handler: s.setup},
		{method: "POST", path: "/setup/token", access: public, limited: true, handler: s.checkSetupToken},
		{method: "POST", path: "/setup/replica/probe", access: public, limited: true, handler: s.probePrimary},
		{method: "POST", path: "/setup/replica", access: public, limited: true, handler: s.setupReplica},

		{method: "POST", path: "/auth/login", access: public, limited: true, handler: s.login},
		{method: "GET", path: "/auth/session", access: partial, stages: allStages, handler: s.session},
		{method: "POST", path: "/auth/logout", access: partial, stages: allStages, handler: s.logout},
		{method: "POST", path: "/auth/session/extend", access: partial, stages: []auth.Stage{auth.StageFull}, limited: true, handler: s.extendSession},
		{method: "POST", path: "/auth/mfa", access: partial, stages: []auth.Stage{auth.StageMFA}, limited: true, handler: s.mfa},

		{method: "POST", path: "/me/totp", access: partial, stages: enroll, handler: s.beginTOTP},
		{method: "POST", path: "/me/totp/confirm", access: partial, stages: enroll, limited: true, handler: s.confirmTOTP},
		{method: "POST", path: "/me/password", access: partial, stages: []auth.Stage{auth.StagePassword, auth.StageFull}, limited: true, handler: s.changePassword},
		{method: "POST", path: "/me/recovery-codes", access: full, handler: s.regenerateRecoveryCodes},

		{method: "GET", path: "/system", access: full, perm: rbac.SystemRead, handler: s.system},
		{method: "GET", path: "/settings", access: full, perm: rbac.SystemRead, handler: s.settings},
		{method: "PUT", path: "/settings", access: full, perm: rbac.SettingsWrite, handler: s.updateSettings},
		{method: "GET", path: "/audit", access: full, perm: rbac.AuditRead, handler: s.listAudit},
		{method: "GET", path: "/sign-ins", access: full, perm: rbac.AuditRead, handler: s.listSignIns},
		{method: "GET", path: "/mfa/overview", access: full, perm: rbac.UsersRead, handler: s.mfaOverview},
		{method: "GET", path: "/tasks", access: full, perm: rbac.TasksRead, handler: s.listTasks},
		{method: "POST", path: "/tasks/acknowledge", access: full, perm: rbac.TasksWrite, handler: s.acknowledgeTasks},
		{method: "GET", path: "/roles", access: full, perm: rbac.RolesRead, handler: s.listRoles},

		{method: "GET", path: "/admins", access: full, perm: rbac.AdminsRead, handler: s.listAdmins},
		{method: "POST", path: "/admins", access: full, perm: rbac.AdminsWrite, handler: s.createAdmin},
		{method: "GET", path: "/admins/{id}", access: full, perm: rbac.AdminsRead, handler: s.getAdmin},
		{method: "PATCH", path: "/admins/{id}", access: full, perm: rbac.AdminsWrite, handler: s.updateAdmin},
		{method: "GET", path: "/controllers", access: full, perm: rbac.SystemRead, handler: s.listControllers},
		{method: "POST", path: "/controllers", access: full, perm: rbac.SettingsWrite, handler: s.addController},
		{method: "POST", path: "/controllers/join", access: public, limited: true, handler: s.joinController},
		{method: "DELETE", path: "/controllers/{id}", access: full, perm: rbac.SettingsWrite, handler: s.removeController},
		{method: "POST", path: "/controllers/{id}/enrollment", access: full, perm: rbac.SettingsWrite, handler: s.controllerEnrollment},
		{method: "POST", path: "/controllers/{id}/install", access: full, perm: rbac.SettingsWrite, handler: s.installController},
		{method: "POST", path: "/controllers/{id}/replicate", access: full, perm: rbac.SettingsWrite, limited: true, handler: s.replicateController},
		{method: "POST", path: "/controllers/{id}/fsmo", access: full, perm: rbac.SettingsWrite, limited: true, handler: s.transferFSMO},
		{method: "GET", path: "/sites", access: full, perm: rbac.SystemRead, handler: s.getSites},
		{method: "POST", path: "/sites", access: full, perm: rbac.SettingsWrite, handler: s.createSite},
		{method: "PUT", path: "/sites/{id}", access: full, perm: rbac.SettingsWrite, handler: s.updateSite},
		{method: "DELETE", path: "/sites/{id}", access: full, perm: rbac.SettingsWrite, handler: s.deleteSite},
		{method: "POST", path: "/sites/{id}/controllers", access: full, perm: rbac.SettingsWrite, handler: s.moveSiteController},
		{method: "POST", path: "/sites/subnets", access: full, perm: rbac.SettingsWrite, handler: s.createSubnet},
		{method: "PUT", path: "/sites/subnets/{id}", access: full, perm: rbac.SettingsWrite, handler: s.updateSubnet},
		{method: "DELETE", path: "/sites/subnets/{id}", access: full, perm: rbac.SettingsWrite, handler: s.deleteSubnet},
		{method: "POST", path: "/sites/links", access: full, perm: rbac.SettingsWrite, handler: s.createSiteLink},
		{method: "PUT", path: "/sites/links/{id}", access: full, perm: rbac.SettingsWrite, handler: s.updateSiteLink},
		{method: "DELETE", path: "/sites/links/{id}", access: full, perm: rbac.SettingsWrite, handler: s.deleteSiteLink},
		{method: "POST", path: "/directory/admin-password", access: full, perm: rbac.SettingsWrite, handler: s.revealAdminPassword},
		{method: "POST", path: "/directory/admin-password/rotate", access: full, perm: rbac.SettingsWrite, handler: s.rotateAdminPassword},

		{method: "GET", path: "/users", access: full, perm: rbac.UsersRead, handler: s.listUsers},
		{method: "POST", path: "/users", access: full, perm: rbac.UsersWrite, handler: s.createUser},
		{method: "GET", path: "/users/proposal", access: full, perm: rbac.UsersWrite, handler: s.proposeUser},
		{method: "POST", path: "/users/import", access: full, perm: rbac.UsersWrite, handler: s.importUsers},
		{method: "GET", path: "/users/{id}", access: full, perm: rbac.UsersRead, handler: s.getUser},
		{method: "GET", path: "/users/{id}/attributes", access: full, perm: rbac.UsersRead, handler: s.getUserAttributes},
		{method: "GET", path: "/shared-mailboxes", access: full, perm: rbac.UsersRead, handler: s.listSharedMailboxes},
		{method: "POST", path: "/shared-mailboxes", access: full, perm: rbac.UsersWrite, handler: s.createSharedMailbox},
		{method: "GET", path: "/shared-mailboxes/{id}", access: full, perm: rbac.UsersRead, handler: s.getSharedMailbox},
		{method: "PATCH", path: "/shared-mailboxes/{id}", access: full, perm: rbac.UsersWrite, handler: s.updateSharedMailbox},
		{method: "DELETE", path: "/shared-mailboxes/{id}", access: full, perm: rbac.UsersWrite, handler: s.deleteSharedMailbox},
		{method: "PUT", path: "/shared-mailboxes/{id}/access", access: full, perm: rbac.UsersWrite, handler: s.setSharedMailboxAccess},
		{method: "PATCH", path: "/users/{id}", access: full, perm: rbac.UsersWrite, handler: s.updateUser},
		{method: "DELETE", path: "/users/{id}", access: full, perm: rbac.UsersWrite, handler: s.deleteUser},
		{method: "POST", path: "/users/{id}/password", access: full, perm: rbac.UsersPassword, handler: s.resetUserPassword},
		{method: "POST", path: "/users/{id}/unlock", access: full, perm: rbac.UsersPassword, handler: s.unlockUser},
		{method: "POST", path: "/users/{id}/move", access: full, perm: rbac.UsersWrite, handler: s.moveUser},
		{method: "POST", path: "/users/{id}/offboard", access: full, perm: rbac.UsersWrite, handler: s.offboardUser},
		{method: "GET", path: "/groups", access: full, perm: rbac.UsersRead, handler: s.listGroups},
		{method: "POST", path: "/groups", access: full, perm: rbac.GroupsWrite, handler: s.createGroup},
		{method: "GET", path: "/groups/{id}", access: full, perm: rbac.UsersRead, handler: s.getGroup},
		{method: "PATCH", path: "/groups/{id}", access: full, perm: rbac.GroupsWrite, handler: s.updateGroup},
		{method: "DELETE", path: "/groups/{id}", access: full, perm: rbac.GroupsWrite, handler: s.deleteGroup},
		{method: "POST", path: "/groups/{id}/members", access: full, perm: rbac.GroupsWrite, handler: s.changeGroupMembers},
		{method: "GET", path: "/auto-groups", access: full, perm: rbac.UsersRead, handler: s.listAutoGroups},
		{method: "POST", path: "/auto-groups", access: full, perm: rbac.GroupsWrite, handler: s.createAutoGroup},
		{method: "POST", path: "/auto-groups/preview", access: full, perm: rbac.UsersRead, handler: s.previewAutoGroup},
		{method: "GET", path: "/auto-groups/{id}", access: full, perm: rbac.UsersRead, handler: s.getAutoGroup},
		{method: "PATCH", path: "/auto-groups/{id}", access: full, perm: rbac.GroupsWrite, handler: s.updateAutoGroup},
		{method: "DELETE", path: "/auto-groups/{id}", access: full, perm: rbac.GroupsWrite, handler: s.deleteAutoGroup},
		{method: "POST", path: "/auto-groups/{id}/sync", access: full, perm: rbac.GroupsWrite, handler: s.syncAutoGroup},

		{method: "GET", path: "/monitoring/alerts", access: full, perm: rbac.SystemRead, handler: s.listHealthAlerts},
		{method: "GET", path: "/monitoring/gelf", access: full, perm: rbac.SystemRead, handler: s.gelfSettings},
		{method: "PUT", path: "/monitoring/gelf", access: full, perm: rbac.MonitoringExport, handler: s.updateGELFSettings},
		{method: "POST", path: "/monitoring/gelf/test", access: full, perm: rbac.MonitoringExport, limited: true, handler: s.testGELF},
		{method: "GET", path: "/webhooks", access: full, perm: rbac.WebhooksWrite, handler: s.listWebhooks},
		{method: "POST", path: "/webhooks", access: full, perm: rbac.WebhooksWrite, handler: s.createWebhook},
		{method: "GET", path: "/webhooks/{id}", access: full, perm: rbac.WebhooksWrite, handler: s.getWebhook},
		{method: "PATCH", path: "/webhooks/{id}", access: full, perm: rbac.WebhooksWrite, handler: s.updateWebhook},
		{method: "DELETE", path: "/webhooks/{id}", access: full, perm: rbac.WebhooksWrite, handler: s.deleteWebhook},
		{method: "POST", path: "/webhooks/{id}/secret", access: full, perm: rbac.WebhooksWrite, handler: s.rotateWebhookSecret},
		{method: "POST", path: "/webhooks/{id}/test", access: full, perm: rbac.WebhooksWrite, limited: true, handler: s.testWebhook},
		{method: "GET", path: "/webhooks/{id}/deliveries", access: full, perm: rbac.WebhooksWrite, handler: s.listWebhookDeliveries},
		{method: "POST", path: "/webhooks/{id}/deliveries/{delivery}/retry", access: full, perm: rbac.WebhooksWrite, handler: s.retryWebhookDelivery},
		{method: "GET", path: "/recycle-bin", access: full, perm: rbac.UsersRead, handler: s.listRecycleBin},
		{method: "POST", path: "/recycle-bin/{id}/restore", access: full, perm: rbac.UsersRead, handler: s.restoreDeleted},
		{method: "POST", path: "/recycle-bin/{id}/forget", access: full, perm: rbac.RecycleBinPurge, handler: s.forgetDeleted},
		{method: "GET", path: "/ous", access: full, perm: rbac.UsersRead, handler: s.listOUs},
		{method: "POST", path: "/ous", access: full, perm: rbac.UsersWrite, handler: s.createOU},
		{method: "PATCH", path: "/ous/{id}", access: full, perm: rbac.UsersWrite, handler: s.updateOU},
		{method: "DELETE", path: "/ous/{id}", access: full, perm: rbac.UsersWrite, handler: s.deleteOU},
		{method: "GET", path: "/user-templates", access: full, perm: rbac.UsersRead, handler: s.listTemplates},
		{method: "POST", path: "/user-templates", access: full, perm: rbac.UsersWrite, handler: s.createTemplate},
		{method: "PUT", path: "/user-templates/{id}", access: full, perm: rbac.UsersWrite, handler: s.updateTemplate},
		{method: "DELETE", path: "/user-templates/{id}", access: full, perm: rbac.UsersWrite, handler: s.deleteTemplate},

		{method: "GET", path: "/dns/zones", access: full, perm: rbac.DNSRead, handler: s.listDNSZones},
		{method: "GET", path: "/dns/zones/{zone}/records", access: full, perm: rbac.DNSRead, handler: s.listDNSRecords},
		{method: "POST", path: "/dns/zones/{zone}/records", access: full, perm: rbac.DNSWrite, handler: s.addDNSRecord},
		{method: "DELETE", path: "/dns/zones/{zone}/records/{id}", access: full, perm: rbac.DNSWrite, handler: s.deleteDNSRecord},

		{method: "GET", path: "/smtp", access: full, perm: rbac.SystemRead, handler: s.smtpSettings},
		{method: "PUT", path: "/smtp", access: full, perm: rbac.SettingsWrite, handler: s.updateSMTPSettings},
		{method: "POST", path: "/smtp/test", access: full, perm: rbac.SettingsWrite, limited: true, handler: s.testSMTP},

		{method: "GET", path: "/backups", access: full, perm: rbac.SystemRead, handler: s.backups},
		{method: "PUT", path: "/backups/settings", access: full, perm: rbac.BackupsWrite, handler: s.updateBackupSettings},
		{method: "POST", path: "/backups/destinations", access: full, perm: rbac.BackupsWrite, handler: s.createBackupDestination},
		{method: "PUT", path: "/backups/destinations/{id}", access: full, perm: rbac.BackupsWrite, handler: s.updateBackupDestination},
		{method: "DELETE", path: "/backups/destinations/{id}", access: full, perm: rbac.BackupsWrite, handler: s.deleteBackupDestination},
		{method: "POST", path: "/backups/destinations/{id}/test", access: full, perm: rbac.BackupsWrite, limited: true, handler: s.testBackupDestination},
		{method: "POST", path: "/backups/run", access: full, perm: rbac.BackupsWrite, handler: s.startBackup},
		{method: "GET", path: "/updates", access: full, perm: rbac.SystemRead, handler: s.getUpdates},
		{method: "POST", path: "/updates/check", access: full, perm: rbac.SettingsWrite, limited: true, handler: s.checkUpdates},
		{method: "POST", path: "/updates/console", access: full, perm: rbac.UpdatesInstall, limited: true, handler: s.updateConsole},
		{method: "POST", path: "/updates/controllers/{id}", access: full, perm: rbac.UpdatesInstall, limited: true, handler: s.updateController},

		// Compliance: audit chain, retention, requests of the persons.
		{method: "GET", path: "/compliance", access: full, perm: rbac.AuditRead, handler: s.getCompliance},
		{method: "POST", path: "/compliance/verify", access: full, perm: rbac.AuditRead, limited: true, handler: s.verifyCompliance},
		{method: "GET", path: "/compliance/anchors", access: full, perm: rbac.AuditRead, handler: s.listAnchors},
		{method: "PUT", path: "/compliance/retention", access: full, perm: rbac.SettingsWrite, handler: s.updateRetention},
		{method: "GET", path: "/security-score", access: full, perm: rbac.SystemRead, handler: s.getSecurityScore},
		{method: "GET", path: "/security-score/history", access: full, perm: rbac.SystemRead, handler: s.securityScoreHistory},
		{method: "PUT", path: "/security-score/checks/{id}/resolution", access: full, perm: rbac.SettingsWrite, handler: s.resolveSecurityCheck},
		{method: "DELETE", path: "/security-score/checks/{id}/resolution", access: full, perm: rbac.SettingsWrite, handler: s.unresolveSecurityCheck},
		{method: "GET", path: "/privacy/requests", access: full, perm: rbac.PrivacyManage, handler: s.listPrivacyRequests},
		{method: "POST", path: "/privacy/requests", access: full, perm: rbac.PrivacyManage, handler: s.createPrivacyRequest},
		{method: "GET", path: "/privacy/requests/{id}", access: full, perm: rbac.PrivacyManage, handler: s.getPrivacyRequest},
		{method: "PATCH", path: "/privacy/requests/{id}", access: full, perm: rbac.PrivacyManage, handler: s.updatePrivacyRequest},
		{method: "POST", path: "/privacy/requests/{id}/extend", access: full, perm: rbac.PrivacyManage, handler: s.extendPrivacyRequest},
		{method: "POST", path: "/privacy/requests/{id}/reject", access: full, perm: rbac.PrivacyManage, handler: s.rejectPrivacyRequest},
		{method: "POST", path: "/privacy/requests/{id}/complete", access: full, perm: rbac.PrivacyManage, handler: s.completePrivacyRequest},
		{method: "POST", path: "/privacy/requests/{id}/export", access: full, perm: rbac.PrivacyManage, limited: true, handler: s.exportPrivacyRequest},
		{method: "POST", path: "/privacy/requests/{id}/erase", access: full, perm: rbac.PrivacyManage, limited: true, handler: s.erasePrivacyRequest},
		{method: "GET", path: "/backups/runs/{id}", access: full, perm: rbac.SystemRead, handler: s.backupRun},
		{method: "GET", path: "/backups/runs/{id}/download", access: full, perm: rbac.BackupsWrite, handler: s.downloadBackup},
		{method: "GET", path: "/endpoints", access: full, perm: rbac.SystemRead, handler: s.listEndpoints},
		{method: "POST", path: "/endpoints", access: full, perm: rbac.SettingsWrite, handler: s.createEndpoint},
		{method: "PUT", path: "/endpoints/settings", access: full, perm: rbac.SettingsWrite, handler: s.updateEndpointSettings},
		{method: "POST", path: "/endpoints/check", access: full, perm: rbac.SettingsWrite, handler: s.checkEndpointRoute},
		{method: "POST", path: "/endpoints/dns-providers", access: full, perm: rbac.SettingsWrite, handler: s.createDNSProvider},
		{method: "PUT", path: "/endpoints/dns-providers/{id}", access: full, perm: rbac.SettingsWrite, handler: s.updateDNSProvider},
		{method: "DELETE", path: "/endpoints/dns-providers/{id}", access: full, perm: rbac.SettingsWrite, handler: s.deleteDNSProvider},
		{method: "POST", path: "/endpoints/dns-providers/{id}/check", access: full, perm: rbac.SettingsWrite, handler: s.checkDNSProvider},
		{method: "POST", path: "/endpoints/{id}/renew", access: full, perm: rbac.SettingsWrite, handler: s.renewEndpoint},
		{method: "PATCH", path: "/endpoints/{id}", access: full, perm: rbac.SettingsWrite, handler: s.updateEndpoint},
		{method: "DELETE", path: "/endpoints/{id}", access: full, perm: rbac.SettingsWrite, handler: s.deleteEndpoint},

		{method: "POST", path: "/dc/enroll", access: public, limited: true, handler: s.dcEnroll},
		{method: "POST", path: "/dc/poll", access: controller, handler: s.dcPoll},
		{method: "POST", path: "/dc/jobs/{id}/result", access: controller, handler: s.dcJobResult},
		{method: "POST", path: "/dc/heartbeat", access: controller, handler: s.dcHeartbeat},
		{method: "POST", path: "/dc/policy", access: controller, handler: s.dcPolicy},
		{method: "POST", path: "/dc/backup/{run}/chunk", access: controller, handler: s.dcBackupChunk},
		{method: "POST", path: "/dc/backup/{run}/done", access: controller, handler: s.dcBackupDone},

		{method: "GET", path: "/app-passwords", access: full, perm: rbac.UsersRead, handler: s.listAllAppPasswords},
		{method: "GET", path: "/users/{id}/app-passwords", access: full, perm: rbac.UsersRead, handler: s.listAppPasswords},
		{method: "POST", path: "/users/{id}/app-passwords", access: full, perm: rbac.UsersPassword, handler: s.createAppPassword},
		{method: "DELETE", path: "/users/{id}/app-passwords/{pid}", access: full, perm: rbac.UsersPassword, handler: s.revokeAppPassword},
		{method: "GET", path: "/users/{id}/ssh-keys", access: full, perm: rbac.UsersRead, handler: s.listUserSSHKeys},
		{method: "POST", path: "/users/{id}/ssh-keys", access: full, perm: rbac.UsersWrite, handler: s.addUserSSHKey},
		{method: "PATCH", path: "/users/{id}/ssh-keys/{kid}", access: full, perm: rbac.UsersWrite, handler: s.updateUserSSHKey},
		{method: "DELETE", path: "/users/{id}/ssh-keys/{kid}", access: full, perm: rbac.UsersWrite, handler: s.deleteUserSSHKey},
		{method: "GET", path: "/auth-clients", access: full, perm: rbac.SystemRead, handler: s.listAuthClients},
		{method: "POST", path: "/auth-clients", access: full, perm: rbac.SettingsWrite, handler: s.createAuthClient},
		{method: "PATCH", path: "/auth-clients/{id}", access: full, perm: rbac.SettingsWrite, handler: s.updateAuthClient},
		{method: "POST", path: "/auth-clients/{id}/token", access: full, perm: rbac.SettingsWrite, handler: s.rotateAuthClient},
		{method: "DELETE", path: "/auth-clients/{id}", access: full, perm: rbac.SettingsWrite, handler: s.deleteAuthClient},
		{method: "POST", path: "/auth/check", access: authClient, handler: s.checkCredentials},
		{method: "GET", path: "/mail/sync", access: authClient, handler: s.mailSync},

		{method: "GET", path: "/devices", access: full, perm: rbac.DevicesRead, handler: s.listDevices},
		{method: "DELETE", path: "/devices/{id}", access: full, perm: rbac.DevicesWrite, handler: s.deleteDevice},
		{method: "POST", path: "/devices/{id}/laps/reveal", access: full, perm: rbac.DevicesSecrets, handler: s.revealLAPS},
		{method: "POST", path: "/devices/{id}/laps/rotate", access: full, perm: rbac.DevicesSecrets, handler: s.rotateLAPS},
		{method: "GET", path: "/controllers/laps", access: full, perm: rbac.DevicesRead, handler: s.listControllersLAPS},
		{method: "POST", path: "/controllers/{id}/laps/reveal", access: full, perm: rbac.ControllersSecrets, handler: s.revealControllerLAPS},
		{method: "POST", path: "/controllers/{id}/laps/rotate", access: full, perm: rbac.ControllersSecrets, handler: s.rotateControllerLAPS},
		{method: "GET", path: "/devices/tokens", access: full, perm: rbac.DevicesRead, handler: s.listDeviceTokens},
		{method: "POST", path: "/devices/tokens", access: full, perm: rbac.DevicesEnroll, handler: s.createDeviceToken},
		{method: "DELETE", path: "/devices/tokens/{id}", access: full, perm: rbac.DevicesEnroll, handler: s.deleteDeviceToken},
		{method: "GET", path: "/devices/settings", access: full, perm: rbac.DevicesRead, handler: s.deviceSettings},
		{method: "PUT", path: "/devices/{id}/agent-update", access: full, perm: rbac.UpdatesInstall, handler: s.putDeviceUpdate},
		{method: "GET", path: "/agent-updates", access: full, perm: rbac.DevicesRead, handler: s.getAgentUpdates},
		{method: "PUT", path: "/agent-updates", access: full, perm: rbac.UpdatesInstall, limited: true, handler: s.putAgentUpdates},
		{method: "PUT", path: "/devices/settings", access: full, perm: rbac.PoliciesWrite, handler: s.updateDeviceSettings},
		{method: "GET", path: "/password-policy", access: full, perm: rbac.UsersRead, handler: s.passwordPolicies},
		{method: "PUT", path: "/password-policy", access: full, perm: rbac.SettingsWrite, handler: s.updateDomainPasswordPolicy},
		{method: "POST", path: "/password-policy/fine-grained", access: full, perm: rbac.SettingsWrite, handler: s.createFineGrainedPolicy},
		{method: "PUT", path: "/password-policy/fine-grained/{id}", access: full, perm: rbac.SettingsWrite, handler: s.updateFineGrainedPolicy},
		{method: "DELETE", path: "/password-policy/fine-grained/{id}", access: full, perm: rbac.SettingsWrite, handler: s.deleteFineGrainedPolicy},
		{method: "GET", path: "/policies/hbac", access: full, perm: rbac.DevicesRead, handler: s.listRules},
		{method: "POST", path: "/policies/hbac", access: full, perm: rbac.PoliciesWrite, handler: s.createRule},
		{method: "PUT", path: "/policies/hbac/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.updateRule},
		{method: "DELETE", path: "/policies/hbac/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.deleteRule},
		{method: "GET", path: "/policies/sudo", access: full, perm: rbac.DevicesRead, handler: s.listRules},
		{method: "POST", path: "/policies/sudo", access: full, perm: rbac.PoliciesWrite, handler: s.createRule},
		{method: "PUT", path: "/policies/sudo/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.updateRule},
		{method: "DELETE", path: "/policies/sudo/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.deleteRule},
		{method: "GET", path: "/policies/elevation", access: full, perm: rbac.DevicesRead, handler: s.listElevationRules},
		{method: "POST", path: "/policies/elevation", access: full, perm: rbac.PoliciesWrite, handler: s.createElevationRule},
		{method: "PUT", path: "/policies/elevation/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.updateElevationRule},
		{method: "DELETE", path: "/policies/elevation/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.deleteElevationRule},
		{method: "GET", path: "/policies/conditional-access", access: full, perm: rbac.SSORead, handler: s.conditionalAccess},
		{method: "POST", path: "/policies/conditional-access/rules", access: full, perm: rbac.PoliciesWrite, handler: s.createCARule},
		{method: "PATCH", path: "/policies/conditional-access/rules/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.updateCARule},
		{method: "DELETE", path: "/policies/conditional-access/rules/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.deleteCARule},
		{method: "POST", path: "/policies/conditional-access/networks", access: full, perm: rbac.PoliciesWrite, handler: s.createCANetwork},
		{method: "PATCH", path: "/policies/conditional-access/networks/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.updateCANetwork},
		{method: "DELETE", path: "/policies/conditional-access/networks/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.deleteCANetwork},
		{method: "GET", path: "/elevations", access: full, perm: rbac.DevicesRead, handler: s.listElevations},
		{method: "POST", path: "/elevations/{id}/approve", access: full, perm: rbac.ElevationApprove, handler: s.approveElevation},
		{method: "POST", path: "/elevations/{id}/deny", access: full, perm: rbac.ElevationApprove, handler: s.denyElevation},
		{method: "POST", path: "/elevations/{id}/revoke", access: full, perm: rbac.ElevationApprove, handler: s.revokeElevation},
		{method: "POST", path: "/agent/enroll", access: public, limited: true, handler: s.agentEnroll},
		{method: "POST", path: "/agent/sync", access: device, handler: s.agentSync},
		{method: "GET", path: "/agent/windows.msi", access: public, handler: s.agentWindowsMSI},

		{method: "GET", path: "/sso/settings", access: full, perm: rbac.SSORead, handler: s.ssoSettings},
		{method: "PUT", path: "/sso/settings", access: full, perm: rbac.SSOWrite, handler: s.updateSSOSettings},
		{method: "GET", path: "/sso/kerberos", access: full, perm: rbac.SSORead, handler: s.kerberosSettings},
		{method: "PUT", path: "/sso/kerberos", access: full, perm: rbac.SSOWrite, handler: s.updateKerberosSettings},
		{method: "DELETE", path: "/sso/kerberos", access: full, perm: rbac.SSOWrite, handler: s.removeKerberos},
		{method: "POST", path: "/sso/kerberos/configure", access: full, perm: rbac.SSOWrite, handler: s.configureKerberos},
		{method: "POST", path: "/sso/kerberos/rotate", access: full, perm: rbac.SSOWrite, handler: s.rotateKerberos},
		{method: "GET", path: "/sso/saml", access: full, perm: rbac.SSORead, handler: s.ssoSAMLInfo},
		{method: "GET", path: "/sso/clients", access: full, perm: rbac.SSORead, handler: s.listSSOClients},
		{method: "POST", path: "/sso/clients", access: full, perm: rbac.SSOWrite, handler: s.createSSOClient},
		{method: "GET", path: "/sso/clients/{id}", access: full, perm: rbac.SSORead, handler: s.getSSOClient},
		{method: "PATCH", path: "/sso/clients/{id}", access: full, perm: rbac.SSOWrite, handler: s.updateSSOClient},
		{method: "DELETE", path: "/sso/clients/{id}", access: full, perm: rbac.SSOWrite, handler: s.deleteSSOClient},
		{method: "POST", path: "/sso/clients/{id}/secret", access: full, perm: rbac.SSOWrite, handler: s.rotateSSOClient},
		{method: "GET", path: "/sso/clients/{id}/token-preview", access: full, perm: rbac.SSORead, handler: s.previewSSOToken},
		{method: "GET", path: "/users/{id}/sso", access: full, perm: rbac.UsersRead, handler: s.userSSO},
		{method: "DELETE", path: "/users/{id}/sso/sessions", access: full, perm: rbac.UsersPassword, handler: s.revokeUserSessions},
		{method: "DELETE", path: "/users/{id}/sso/mfa", access: full, perm: rbac.UsersMFA, handler: s.resetUserMFA},
		{method: "GET", path: "/users/{id}/passkeys", access: full, perm: rbac.UsersRead, handler: s.listUserPasskeys},
		{method: "DELETE", path: "/users/{id}/passkeys/{pid}", access: full, perm: rbac.UsersMFA, handler: s.deleteUserPasskey},
		{method: "GET", path: "/users/{id}/temporary-access-pass", access: full, perm: rbac.UsersRead, handler: s.userTAP},
		{method: "POST", path: "/users/{id}/temporary-access-pass", access: full, perm: rbac.UsersMFA, handler: s.createUserTAP},
		{method: "DELETE", path: "/users/{id}/temporary-access-pass", access: full, perm: rbac.UsersMFA, handler: s.revokeUserTAP},

		// Look of the sign-in pages, Mon espace and the console.
		{method: "GET", path: "/ssh/settings", access: full, perm: rbac.DevicesRead, handler: s.sshSettings},
		{method: "PUT", path: "/ssh/settings", access: full, perm: rbac.PoliciesWrite, handler: s.updateSSHSettings},
		{method: "GET", path: "/ssh/ca", access: public, handler: s.publicSSHCA},
		{method: "GET", path: "/radius/settings", access: full, perm: rbac.DevicesRead, handler: s.radiusSettings},
		{method: "PUT", path: "/radius/settings", access: full, perm: rbac.PoliciesWrite, handler: s.updateRadiusSettings},
		{method: "GET", path: "/radius/ca", access: full, perm: rbac.DevicesRead, handler: s.radiusCA},
		{method: "GET", path: "/radius/clients", access: full, perm: rbac.DevicesRead, handler: s.listRadiusClients},
		{method: "POST", path: "/radius/clients", access: full, perm: rbac.PoliciesWrite, handler: s.createRadiusClient},
		{method: "PATCH", path: "/radius/clients/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.updateRadiusClient},
		{method: "POST", path: "/radius/clients/{id}/secret", access: full, perm: rbac.PoliciesWrite, handler: s.rotateRadiusSecret},
		{method: "DELETE", path: "/radius/clients/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.deleteRadiusClient},
		{method: "GET", path: "/radius/rules", access: full, perm: rbac.DevicesRead, handler: s.listRadiusRules},
		{method: "POST", path: "/radius/rules", access: full, perm: rbac.PoliciesWrite, handler: s.createRadiusRule},
		{method: "PUT", path: "/radius/rules/order", access: full, perm: rbac.PoliciesWrite, handler: s.orderRadiusRules},
		{method: "PATCH", path: "/radius/rules/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.updateRadiusRule},
		{method: "DELETE", path: "/radius/rules/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.deleteRadiusRule},
		{method: "GET", path: "/radius/events", access: full, perm: rbac.DevicesRead, handler: s.listRadiusEvents},
		{method: "GET", path: "/tacacs/settings", access: full, perm: rbac.DevicesRead, handler: s.tacacsSettings},
		{method: "PUT", path: "/tacacs/settings", access: full, perm: rbac.PoliciesWrite, handler: s.updateTacacsSettings},
		{method: "GET", path: "/tacacs/devices", access: full, perm: rbac.DevicesRead, handler: s.listTacacsDevices},
		{method: "POST", path: "/tacacs/devices", access: full, perm: rbac.PoliciesWrite, handler: s.createTacacsDevice},
		{method: "PATCH", path: "/tacacs/devices/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.updateTacacsDevice},
		{method: "POST", path: "/tacacs/devices/{id}/secret", access: full, perm: rbac.PoliciesWrite, handler: s.rotateTacacsSecret},
		{method: "DELETE", path: "/tacacs/devices/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.deleteTacacsDevice},
		{method: "GET", path: "/tacacs/rules", access: full, perm: rbac.DevicesRead, handler: s.listTacacsRules},
		{method: "POST", path: "/tacacs/rules", access: full, perm: rbac.PoliciesWrite, handler: s.createTacacsRule},
		{method: "PUT", path: "/tacacs/rules/order", access: full, perm: rbac.PoliciesWrite, handler: s.orderTacacsRules},
		{method: "PATCH", path: "/tacacs/rules/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.updateTacacsRule},
		{method: "DELETE", path: "/tacacs/rules/{id}", access: full, perm: rbac.PoliciesWrite, handler: s.deleteTacacsRule},
		{method: "GET", path: "/tacacs/events", access: full, perm: rbac.DevicesRead, handler: s.listTacacsEvents},
		{method: "GET", path: "/smartcards/settings", access: full, perm: rbac.SmartcardsRead, handler: s.smartcardSettings},
		{method: "PUT", path: "/smartcards/settings", access: full, perm: rbac.SettingsWrite, handler: s.updateSmartcardSettings},
		{method: "GET", path: "/smartcards/controllers", access: full, perm: rbac.SmartcardsRead, handler: s.smartcardControllers},
		{method: "GET", path: "/smartcards", access: full, perm: rbac.SmartcardsRead, handler: s.listSmartcards},
		{method: "POST", path: "/smartcards/{id}/suspend", access: full, perm: rbac.SmartcardsWrite, handler: s.changeSmartcard("suspend")},
		{method: "POST", path: "/smartcards/{id}/resume", access: full, perm: rbac.SmartcardsWrite, handler: s.changeSmartcard("resume")},
		{method: "POST", path: "/smartcards/{id}/revoke", access: full, perm: rbac.SmartcardsWrite, handler: s.changeSmartcard("revoke")},
		{method: "POST", path: "/smartcards/{id}/unblock", access: full, perm: rbac.SmartcardsWrite, handler: s.createSmartcardUnblock},
		{method: "GET", path: "/users/{id}/smartcards", access: full, perm: rbac.SmartcardsRead, handler: s.userSmartcards},
		{method: "POST", path: "/users/{id}/smartcards/enrollments", access: full, perm: rbac.SmartcardsWrite, handler: s.createSmartcardEnrollment},
		{method: "POST", path: "/smartcards/enroll/begin", access: public, limited: true, handler: s.smartcardEnrollBegin},
		{method: "POST", path: "/smartcards/enroll/issue", access: public, limited: true, handler: s.smartcardEnrollIssue},
		{method: "POST", path: "/smartcards/unblock/begin", access: public, limited: true, handler: s.smartcardUnblockBegin},
		{method: "POST", path: "/smartcards/unblock/finish", access: public, limited: true, handler: s.smartcardUnblockFinish},
		{method: "POST", path: "/ssh/device", access: public, limited: true, handler: s.sshDeviceStart},
		{method: "POST", path: "/ssh/device/token", access: public, handler: s.sshDeviceToken},

		{method: "GET", path: "/branding", access: public, handler: s.getBranding},
		{method: "GET", path: "/branding/logo", access: public, handler: s.brandingImage(branding.ImageLogo)},
		{method: "GET", path: "/branding/background", access: public, handler: s.brandingImage(branding.ImageBackground)},
		{method: "PUT", path: "/branding", access: full, perm: rbac.SettingsWrite, handler: s.updateBranding},

		// Sign-in of directory users (applications and Mon espace).
		{method: "GET", path: "/sign-in", access: public, handler: s.ssoStatus},
		{method: "POST", path: "/sign-in", access: public, limited: true, handler: s.userSignIn},
		{method: "POST", path: "/sign-in/kerberos", access: public, limited: true, handler: s.userSignInKerberos},
		// Limited in the handler: refusals come back to the sign-in page.
		{method: "GET", path: "/sign-in/certificate", access: public, handler: s.userSignInCertificate},
		{method: "POST", path: "/sign-in/passkey/options", access: public, limited: true, handler: s.userPasskeyOptions},
		{method: "POST", path: "/sign-in/passkey", access: public, limited: true, handler: s.userSignInPasskey},
		{method: "POST", path: "/sign-in/temporary-access-pass", access: public, limited: true, handler: s.userSignInTAP},
		{method: "GET", path: "/sign-in/session", access: user, userStages: userAllStages, handler: s.userSession},
		{method: "POST", path: "/sign-in/sign-out", access: user, userStages: userAllStages, handler: s.userSignOut},
		{method: "POST", path: "/sign-in/mfa", access: user, userStages: []string{sso.StageMFA}, limited: true, handler: s.userMFA},
		{method: "POST", path: "/sign-in/mfa/passkey/options", access: user, userStages: []string{sso.StageMFA}, limited: true, handler: s.userMFAPasskeyOptions},
		{method: "POST", path: "/sign-in/mfa/passkey", access: user, userStages: []string{sso.StageMFA}, limited: true, handler: s.userMFAPasskey},
		{method: "POST", path: "/sign-in/totp", access: user, userStages: userSetup, handler: s.userBeginTOTP},
		{method: "POST", path: "/sign-in/totp/confirm", access: user, userStages: userSetup, limited: true, handler: s.userConfirmTOTP},
		{method: "POST", path: "/sign-in/passkeys/options", access: user, userStages: userSetup, limited: true, handler: s.userPasskeyRegisterOptions},
		{method: "POST", path: "/sign-in/passkeys", access: user, userStages: userSetup, limited: true, handler: s.userPasskeyRegister},
		{method: "POST", path: "/sign-in/password", access: user, userStages: []string{sso.StagePassword, sso.StageFull}, limited: true, handler: s.userChangePassword},
		{method: "GET", path: "/sign-in/login", access: public, handler: s.ssoLoginInfo},
		{method: "POST", path: "/sign-in/login", access: user, userStages: []string{sso.StageFull}, handler: s.ssoAcceptLogin},
		{method: "POST", path: "/sign-in/consent", access: public, limited: true, handler: s.ssoConsent},
		{method: "GET", path: "/sign-in/saml", access: public, handler: s.samlRequestInfo},
		{method: "POST", path: "/sign-in/saml", access: user, userStages: []string{sso.StageFull}, handler: s.samlAccept},
		{method: "POST", path: "/sign-in/logout", access: public, limited: true, handler: s.ssoLogout},

		// Mon espace.
		{method: "GET", path: "/account", access: user, userStages: userFull, handler: s.account},
		{method: "GET", path: "/account/apps", access: user, userStages: userFull, handler: s.accountApps},
		{method: "GET", path: "/account/sessions", access: user, userStages: userFull, handler: s.accountSessions},
		{method: "DELETE", path: "/account/sessions/{id}", access: user, userStages: userFull, handler: s.accountRevokeSession},
		{method: "POST", path: "/account/sessions/revoke-others", access: user, userStages: userFull, handler: s.accountRevokeOthers},
		{method: "POST", path: "/account/recovery-codes", access: user, userStages: userFull, handler: s.accountRecoveryCodes},
		{method: "GET", path: "/account/ssh", access: user, userStages: userFull, handler: s.accountSSH},
		{method: "GET", path: "/account/ssh/cli/windows", access: user, userStages: userFull, handler: s.accountSSHCLIWindows},
		{method: "POST", path: "/account/ssh/certificate", access: user, userStages: userFull, limited: true, handler: s.accountSSHCertificate},
		{method: "GET", path: "/account/ssh/device/{code}", access: user, userStages: userFull, limited: true, handler: s.accountSSHDevice},
		{method: "POST", path: "/account/ssh/device/{code}/approve", access: user, userStages: userFull, limited: true, handler: s.accountSSHDeviceApprove},
		{method: "POST", path: "/account/ssh/device/{code}/deny", access: user, userStages: userFull, limited: true, handler: s.accountSSHDeviceDeny},
		{method: "GET", path: "/account/smartcards", access: user, userStages: userFull, handler: s.accountSmartcards},
		{method: "POST", path: "/account/smartcards/enrollments", access: user, userStages: userFull, limited: true, handler: s.accountSmartcardEnrollment},
		{method: "POST", path: "/account/smartcards/{id}/revoke", access: user, userStages: userFull, handler: s.accountRevokeSmartcard},
		{method: "POST", path: "/account/smartcards/{id}/unblock", access: user, userStages: userFull, limited: true, handler: s.accountSmartcardUnblock},
		{method: "GET", path: "/account/app-passwords", access: user, userStages: userFull, handler: s.accountAppPasswords},
		{method: "POST", path: "/account/app-passwords", access: user, userStages: userFull, handler: s.accountCreateAppPassword},
		{method: "DELETE", path: "/account/app-passwords/{id}", access: user, userStages: userFull, handler: s.accountRevokeAppPassword},
		{method: "GET", path: "/account/ssh-keys", access: user, userStages: userFull, handler: s.accountSSHKeys},
		{method: "POST", path: "/account/ssh-keys", access: user, userStages: userFull, handler: s.accountAddSSHKey},
		{method: "PATCH", path: "/account/ssh-keys/{id}", access: user, userStages: userFull, handler: s.accountUpdateSSHKey},
		{method: "DELETE", path: "/account/ssh-keys/{id}", access: user, userStages: userFull, handler: s.accountDeleteSSHKey},
		{method: "GET", path: "/account/passkeys", access: user, userStages: userFull, handler: s.accountPasskeys},
		{method: "PATCH", path: "/account/passkeys/{id}", access: user, userStages: userFull, handler: s.accountRenamePasskey},
		{method: "DELETE", path: "/account/passkeys/{id}", access: user, userStages: userFull, handler: s.accountDeletePasskey},
		{method: "GET", path: "/account/elevations", access: user, userStages: userFull, handler: s.accountElevations},
		{method: "POST", path: "/account/elevations", access: user, userStages: userFull, handler: s.accountAskElevation},
		{method: "POST", path: "/account/elevations/{id}/cancel", access: user, userStages: userFull, handler: s.accountCancelElevation},

		{method: "PUT", path: "/admins/{id}/roles", access: full, perm: rbac.RolesAssign, handler: s.setAdminRoles},
		{method: "POST", path: "/admins/{id}/reset-password", access: full, perm: rbac.AdminsWrite, handler: s.resetAdminPassword},
		{method: "POST", path: "/admins/{id}/reset-mfa", access: full, perm: rbac.AdminsWrite, handler: s.resetAdminMFA},
	}
}

var allStages = []auth.Stage{auth.StageMFA, auth.StageEnroll, auth.StagePassword, auth.StageFull}

var (
	userAllStages = []string{sso.StageMFA, sso.StageEnroll, sso.StagePassword, sso.StageSetup, sso.StageFull}
	userFull      = []string{sso.StageFull}
	// userSetup: registering a second factor (sign-in, temporary access
	// pass, Mon espace).
	userSetup = []string{sso.StageEnroll, sso.StageSetup, sso.StageFull}
)

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.routes() {
		mux.Handle(rt.method+" "+apiPrefix+rt.path, s.wrap(rt))
	}
	mux.HandleFunc("GET /api/openapi.yaml", serveOpenAPI)
	mux.HandleFunc("GET /api/openapi.json", s.serveOpenAPIJSON)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, s.log, errNotFound)
	})
	if s.ssoProxy != nil {
		for _, p := range []string{"/oauth2/", "/.well-known/openid-configuration", "/.well-known/jwks.json", "/userinfo"} {
			mux.Handle(p, s.watchTokenEndpoint(s.silentAuth(s.ssoProxy)))
		}
	}
	if s.sso != nil {
		s.samlPages(mux)
	}
	mux.Handle("/", s.console)
	admin := s.ssoRoutes()
	return s.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.ssoHosts.has(r.Context(), s, requestHost(r)) {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/compte", http.StatusFound)
				return
			}
			if !ssoAllowed(r, admin) {
				if strings.HasPrefix(r.URL.Path, "/api/") {
					writeError(w, r, s.log, errNotFound)
				} else {
					http.NotFound(w, r)
				}
				return
			}
		}
		if h := s.relay.Load(); h != nil && relayed(r.URL.Path) {
			if isBackupDownload(r.URL.Path) {
				// An archive relayed from the primary: up to 8 GiB.
				extendWrite(w, 8<<30)
			}
			(*h).ServeHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	}))
}

// wrap applies access control to one route.
func (s *Server) wrap(rt route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if rt.limited && !s.authRate.allow(rateKey(clientIP(r.Context()))) {
			w.Header().Set("Retry-After", "60")
			writeError(w, r, s.log, errRateLimited)
			return
		}
		ctx := r.Context()
		switch rt.access {
		case controller:
			cctx, err := s.authenticateController(r)
			if err != nil {
				writeError(w, r, s.log, err)
				return
			}
			ctx = cctx
		case authClient:
			cctx, err := s.authenticateAuthClient(r)
			if err != nil {
				writeError(w, r, s.log, err)
				return
			}
			ctx = cctx
		case device:
			cctx, err := s.authenticateDevice(r)
			if err != nil {
				writeError(w, r, s.log, err)
				return
			}
			ctx = cctx
		case user:
			sess, err := s.authenticateUser(r)
			if err != nil {
				s.clearUserCookie(w)
				writeError(w, r, s.log, err)
				return
			}
			if !slices.Contains(rt.userStages, sess.Stage) {
				e := errorf(http.StatusForbidden, "stage_required", "sign-in is not complete: current stage is %s", sess.Stage)
				e.Details = map[string]string{"stage": sess.Stage}
				writeError(w, r, s.log, e)
				return
			}
			ctx = withUserActor(withUserSession(ctx, sess), sess)
		case public:
		default:
			p, err := s.authenticate(r)
			if err != nil {
				if r.Header.Get("Authorization") == "" {
					clearSessionCookie(w, s.cfg.SecureCookies())
				}
				writeError(w, r, s.log, err)
				return
			}
			if err := checkAccess(rt, p); err != nil {
				writeError(w, r, s.log, err)
				return
			}
			ctx = withPrincipal(ctx, p)
			a := audit.ActorFrom(ctx)
			a.ID, a.Name = p.account.ID, p.account.Username
			if p.service {
				// A service account has no row in accounts and its ID is
				// not a UUID (audit_events.actor_id): its name is kept.
				a.ID = ""
			}
			ctx = audit.WithActor(ctx, a)
		}
		if err := rt.handler(w, r.WithContext(ctx)); err != nil {
			writeError(w, r, s.log, err)
		}
	})
}

func checkAccess(rt route, p *principal) error {
	switch rt.access {
	case partial:
		if p.service {
			return forbidden("session")
		}
		for _, st := range rt.stages {
			if p.session.Stage == st {
				return nil
			}
		}
		return stageError(p.session.Stage)
	case full:
		if p.session.Stage != auth.StageFull {
			return stageError(p.session.Stage)
		}
		if p.service && rt.perm == "" {
			return forbidden("session")
		}
		if rt.perm != "" && !p.perms.Has(rt.perm) {
			return forbidden(string(rt.perm))
		}
	}
	return nil
}

func stageError(st auth.Stage) *Error {
	e := errorf(http.StatusForbidden, "stage_required", "sign-in is not complete: current stage is %s", st)
	e.Details = map[string]string{"stage": string(st)}
	return e
}

// principal is the authenticated caller.
type principal struct {
	session auth.Session
	account auth.Account
	perms   rbac.Set
	// service: a service account with an OAuth 2.0 access token.
	service bool
}

// authenticateServiceAccount accepts the access token of a service
// account (client credentials): its scopes are LibreDS permissions.
func (s *Server) authenticateServiceAccount(r *http.Request, token string) (*principal, error) {
	sa, err := s.sso.AuthenticateToken(r.Context(), token)
	if errors.Is(err, sso.ErrSessionInvalid) {
		s.badToken(r, tokenServiceAccount, token)
		return nil, errUnauthorized
	}
	if err != nil {
		return nil, ssoError(err)
	}
	perms := make([]rbac.Permission, 0, len(sa.Scopes))
	for _, sc := range sa.Scopes {
		perms = append(perms, rbac.Permission(sc))
	}
	return &principal{
		session: auth.Session{Stage: auth.StageFull},
		account: auth.Account{ID: "svc:" + sa.ID, Username: sa.Name},
		perms:   rbac.NewSet(perms), service: true,
	}, nil
}

type principalKey struct{}

func withPrincipal(ctx context.Context, p *principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

func principalFrom(ctx context.Context) *principal {
	p, _ := ctx.Value(principalKey{}).(*principal)
	return p
}

func (s *Server) authenticate(r *http.Request) (*principal, error) {
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && s.sso != nil {
		return s.authenticateServiceAccount(r, strings.TrimSpace(tok))
	}
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		return nil, errUnauthorized
	}
	sess, acc, err := s.auth.Authenticate(r.Context(), c.Value)
	if errors.Is(err, auth.ErrSessionInvalid) {
		return nil, errUnauthorized
	}
	if err != nil {
		return nil, err
	}
	perms, err := rbac.AccountPermissions(r.Context(), s.pool, acc.ID)
	if err != nil {
		return nil, err
	}
	return &principal{session: sess, account: acc, perms: perms}, nil
}

// Cookies are Secure whenever the console is served over HTTPS (see
// config.SecureCookies); plain HTTP is allowed for a local listener only.
func setSessionCookie(w http.ResponseWriter, token string, secure bool) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure follows the deployment, see above.
		Name: SessionCookie, Value: token, Path: "/",
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode,
	})
}

func clearSessionCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure follows the deployment, see setSessionCookie.
		Name: SessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode,
	})
}

type ctxKey int

const (
	requestIDKey ctxKey = iota
	clientIPKey
)

func requestID(ctx context.Context) string {
	s, _ := ctx.Value(requestIDKey).(string)
	return s
}

func clientIP(ctx context.Context) string {
	s, _ := ctx.Value(clientIPKey).(string)
	return s
}

// statusRecorder captures the response status for access logs.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b) //nolint:wrapcheck // transparent ResponseWriter wrapper.
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rid := newRequestID()
		ip := s.resolveClientIP(r)
		ctx := context.WithValue(r.Context(), requestIDKey, rid)
		ctx = context.WithValue(ctx, clientIPKey, ip)
		ctx = audit.WithActor(ctx, audit.Actor{Name: "anonymous", IP: ip, UserAgent: r.UserAgent(), RequestID: rid})
		r = r.WithContext(ctx)

		h := w.Header()
		h.Set("X-Request-Id", rid)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if s.cfg.SecureCookies() {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}

		rec := &statusRecorder{ResponseWriter: w}
		defer func() {
			if v := recover(); v != nil {
				s.log.Error("panic", "request_id", rid, "panic", v, "stack", string(debug.Stack()))
				if rec.status == 0 {
					writeError(rec, r, s.log, errorf(http.StatusInternalServerError, "internal", "internal error (request %s)", rid))
				}
			}
			if strings.HasPrefix(r.URL.Path, "/api/") {
				s.log.Info("http", "method", r.Method, "path", r.URL.Path, "status", rec.status,
					"duration_ms", time.Since(start).Milliseconds(), "ip", ip, "request_id", rid)
			}
		}()

		if isUnsafe(r.Method) && strings.HasPrefix(r.URL.Path, "/api/") {
			if err := s.checkOrigin(r); err != nil {
				writeError(rec, r, s.log, err)
				return
			}
			limit := int64(maxBodyBytes)
			switch {
			case r.URL.Path == apiPrefix+"/branding":
				limit = brandingBodyBytes
			case isBackupChunk(r.URL.Path):
				limit = chunkBodyBytes
			}
			r.Body = http.MaxBytesReader(rec, r.Body, limit)
		}
		next.ServeHTTP(rec, r)
	})
}

func isUnsafe(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// checkOrigin blocks cross-site requests on state-changing endpoints
// (defence in depth on top of SameSite=Strict cookies).
func (s *Server) checkOrigin(r *http.Request) error {
	bad := errorf(http.StatusForbidden, "cross_origin", "cross-origin request refused")
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return bad
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return nil
	}
	if s.origins[origin] {
		return nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host != r.Host {
		return bad
	}
	return nil
}

func (s *Server) resolveClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || r.Header.Get("X-Forwarded-For") == "" || (!s.trusted(addr) && !s.isRelay(r.Context(), addr)) {
		return host
	}
	// Walk X-Forwarded-For from the right, skipping trusted proxies.
	parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			break
		}
		if !s.trusted(a) {
			return a.String()
		}
	}
	return host
}

func (s *Server) trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range s.proxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func newRequestID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
