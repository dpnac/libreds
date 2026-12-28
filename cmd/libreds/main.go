// Command libreds is the LibreDS server: REST API, embedded console and
// background workers, plus maintenance subcommands.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/adminlink"
	"github.com/dpnac/libreds/internal/api"
	"github.com/dpnac/libreds/internal/apppass"
	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/autogroups"
	"github.com/dpnac/libreds/internal/backup"
	"github.com/dpnac/libreds/internal/compliance"
	"github.com/dpnac/libreds/internal/config"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/devices"
	"github.com/dpnac/libreds/internal/dirsvc"
	"github.com/dpnac/libreds/internal/elevation"
	"github.com/dpnac/libreds/internal/endpoints"
	"github.com/dpnac/libreds/internal/gelf"
	"github.com/dpnac/libreds/internal/health"
	"github.com/dpnac/libreds/internal/mail"
	"github.com/dpnac/libreds/internal/org"
	"github.com/dpnac/libreds/internal/pkgupdate"
	"github.com/dpnac/libreds/internal/pubcert"
	"github.com/dpnac/libreds/internal/radius"
	"github.com/dpnac/libreds/internal/rbac"
	"github.com/dpnac/libreds/internal/replica"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/secscore"
	"github.com/dpnac/libreds/internal/selftls"
	"github.com/dpnac/libreds/internal/smartcard"
	"github.com/dpnac/libreds/internal/sshca"
	"github.com/dpnac/libreds/internal/sshkeys"
	"github.com/dpnac/libreds/internal/sso"
	"github.com/dpnac/libreds/internal/tasks"
	"github.com/dpnac/libreds/internal/updates"
	"github.com/dpnac/libreds/internal/upgrade"
	"github.com/dpnac/libreds/internal/webhooks"
	"github.com/dpnac/libreds/web"
)

// version is set at build time (-X main.version=...).
var version = "dev"

const usage = `Usage: libreds <command> [flags]

Commands:
  serve          run the API, console and workers
  migrate        apply database migrations (with -backup-dir: pg_dump first)
  setup-token    print the one-time token for the first-administrator setup
  admin          administrator recovery: create, reset-password, reset-mfa
  backup         check (verify) or restore (restore) an encrypted backup
  auth-check     check a password with LibreDS for Dovecot (checkpassword) or PAM (pam_exec)
  mail-sync      apply the shared mailboxes to Dovecot (IMAP rights) and Postfix (senders map)
  update-run     install the update asked from the console (root, libreds-update.service)
  version        print the version

Run "libreds <command> -h" for the flags of a command.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch os.Args[1] {
	case "migrate", "setup-token", "admin":
		dropRoot()
	}

	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "serve":
		err = runServe(ctx, args)
	case "migrate":
		err = runMigrate(ctx, args)
	case "setup-token":
		err = runSetupToken(ctx, args)
	case "admin":
		err = runAdmin(ctx, args)
	case "backup":
		err = runBackup(ctx, args)
	case "auth-check":
		authCheckMain(ctx, args)
	case "mail-sync":
		mailSyncMain(ctx, args)
	case "update-run":
		err = runUpdate(ctx, args)
	case "version", "-version", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "libreds:", err)
		os.Exit(1)
	}
}

func newLogger(cfg config.Log, w io.Writer) *slog.Logger {
	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.Level))
	opts := &slog.HandlerOptions{Level: level}
	if cfg.Format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

// env bundles what every command needs.
type env struct {
	cfg  config.Config
	log  *slog.Logger
	pool *pgxpool.Pool
}

func (e *env) close() {
	if e.pool != nil {
		e.pool.Close()
	}
}

func load(ctx context.Context, configPath string, openDB bool) (*env, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	e := &env{cfg: cfg, log: newLogger(cfg.Log, os.Stderr)}
	if openDB {
		e.pool, err = db.Open(ctx, cfg.Database.URL, cfg.Database.MaxConns)
		if err != nil {
			return nil, err
		}
	}
	return e, nil
}

func configFlag(fs *flag.FlagSet) *string {
	def := config.DefaultPath
	if _, err := os.Stat(def); err != nil {
		def = ""
	}
	return fs.String("config", def, "configuration file (empty: defaults and LIBREDS_* variables)")
}

func runServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := configFlag(fs)
	migrate := fs.Bool("migrate", false, "apply pending migrations before starting (overrides database.auto_migrate)")
	_ = fs.Parse(args)

	e, err := load(ctx, *cfgPath, true)
	if err != nil {
		return err
	}
	defer e.close()
	log := e.log
	log.Info("starting libreds", "version", version, "listen", e.cfg.HTTP.Listen)

	if *migrate || e.cfg.Database.AutoMigrate {
		if _, err := db.Migrate(ctx, e.pool, log); err != nil {
			return err
		}
	}
	st, err := db.GetStatus(ctx, e.pool)
	if err != nil {
		return err
	}
	if len(st.Pending) > 0 {
		return fmt.Errorf("%d database migration(s) pending: run \"libreds migrate\" (packages do it from postinst, after a backup)", len(st.Pending))
	}
	if err := rbac.SyncBuiltins(ctx, e.pool); err != nil {
		return err
	}

	key, err := secretbox.LoadOrCreateKey(filepath.Join(e.cfg.DataDir, "master.key"))
	if err != nil {
		return err
	}
	box, err := secretbox.New(key)
	if err != nil {
		return err
	}
	authSvc := auth.NewService(e.pool, box, e.cfg.Auth)

	rep, err := replica.Load(ctx, e.pool)
	if err != nil {
		return err
	}
	n, err := auth.CountAccounts(ctx, e.pool)
	if err != nil {
		return err
	}
	if rep != nil {
		log.Info("replica console: the API is relayed to the primary", "primary", rep.PrimaryURL)
	} else if n == 0 {
		if _, err := auth.EnsureSetupToken(e.cfg.DataDir); err != nil {
			return err
		}
		log.Warn("no administrator yet: open the console to create the first one",
			"setup_token_file", filepath.Join(e.cfg.DataDir, auth.SetupTokenFile),
			"hint", "sudo libreds setup-token")
	}

	queue := tasks.New(e.pool, log.With("component", "tasks"))
	registerMaintenance(queue, authSvc, e.pool, log)
	dcSvc := dc.NewService(e.pool, box, queue)
	dirSvc := dirsvc.New(e.pool, func(ctx context.Context) (dirsvc.Connector, error) {
		return dcSvc.Directory(ctx)
	}, dc.ServiceAccount)
	appPasswords := apppass.New(e.pool)
	dirSvc.SetRevoker(appPasswords)
	devSvc := devices.New(e.pool, func(ctx context.Context) (devices.Directory, error) {
		return dcSvc.Directory(ctx)
	}, dcSvc.AgentDomain)
	// Local administrator passwords (LAPS) are sealed with the master key.
	devSvc.Box = box
	// The agents update themselves to the console's version.
	devSvc.Version = version
	sshSvc := sshca.New(e.pool, box)
	devSvc.SSH = sshSvc
	// SSH public keys of the accounts, written on the Linux servers.
	sshKeys := sshkeys.New(e.pool)
	devSvc.SSHKeys = sshKeys
	// Temporary elevations, applied by the agents until they end.
	elevSvc := elevation.New(e.pool, dirSvc)
	devSvc.Elevations = elevSvc
	// Automatic membership: group members decided by rules.
	autoSvc := autogroups.New(e.pool, dirSvc)
	dirSvc.SetManagedGroups(autoSvc)
	radiusSvc := radius.New(e.pool, box)
	radiusSvc.Dir = func(ctx context.Context) (radius.Directory, error) { return dirSvc, nil }
	scSvc := smartcard.New(e.pool, box)
	scSvc.Dir = func(ctx context.Context) (smartcard.Directory, error) { return dirSvc, nil }
	scSvc.Domain = func(ctx context.Context) (string, error) {
		o, err := org.Get(ctx, e.pool)
		return o.ADDomain, err //nolint:wrapcheck // already wrapped.
	}
	scSvc.Organization = func(ctx context.Context) (string, error) {
		o, err := org.Get(ctx, e.pool)
		return o.Name, err //nolint:wrapcheck // already wrapped.
	}
	scSvc.Publisher = func(ctx context.Context) (smartcard.Publisher, error) {
		return dcSvc.Directory(ctx) //nolint:wrapcheck // already wrapped.
	}
	devSvc.SmartCard = scSvc
	// EAP-TLS: the controllers accept the current certificates of the
	// active cards.
	radiusSvc.Certificates = scSvc.RADIUSCertificates
	links := adminlink.New(authSvc, dirSvc, log.With("component", "adminlink"))

	// Single sign-on: Hydra runs on the primary only, next to the console.
	var hydra *sso.Runner
	if rep == nil {
		hydraDSN, err := sso.HydraDSN(e.cfg.Database.URL)
		if err != nil {
			return err
		}
		hydra = &sso.Runner{
			Binary: e.cfg.SSO.HydraBinary, Dir: filepath.Join(e.cfg.DataDir, "hydra"), DSN: hydraDSN,
			Log: log.With("component", "sso"),
		}
	}
	ssoSvc := sso.New(e.pool, box, hydra, dirSvc, log.With("component", "sso"))
	// A console administrator mirrored in the directory signs in to the
	// single sign-on with the console's second factor.
	ssoSvc.SetLinkedMFA(authSvc)
	// Kerberos sign-in: the service account of the SSO name.
	ssoSvc.SetKerberosDirectory(func(ctx context.Context) (sso.KerberosDirectory, error) {
		return dcSvc.Directory(ctx)
	})
	// Smart card sign-in: the certificate presented on the certificate
	// listener must be the current one of an active card.
	ssoSvc.SetCertificateVerifier(func(ctx context.Context, cert *x509.Certificate) (string, bool, error) {
		c, err := scSvc.VerifyLogin(ctx, cert)
		switch {
		case errors.Is(err, smartcard.ErrDisabled):
			return "", false, sso.ErrCertificateDisabled
		case errors.Is(err, smartcard.ErrLoginRefused):
			return "", false, fmt.Errorf("%w: %w", sso.ErrCertificateFailed, err)
		case err != nil:
			return "", false, err //nolint:wrapcheck // wrapped by smartcard.
		}
		return c.UserID, c.Kind == smartcard.KindFile, nil
	})
	// Computers let their browsers send Kerberos tickets to the SSO name.
	devSvc.IntegratedAuthHosts = ssoSvc.KerberosHosts
	dirSvc.SetSessionRevoker(ssoSvc)
	dirSvc.AddCertificateRevoker(sshSvc)
	// Disabled accounts' SSH keys are suspended, deleted accounts' removed.
	dirSvc.AddCertificateRevoker(sshKeys)
	// Disabled or deleted accounts lose their elevations.
	dirSvc.AddCertificateRevoker(elevSvc)
	// Disabled or deleted accounts lose their smart card certificates.
	dirSvc.AddCertificateRevoker(scSvc)
	if rep == nil {
		// The authority and its revocation list are published in the
		// directory, where the domain members read them.
		queue.Handle("smartcard.publish", func(ctx context.Context, _ tasks.Task) error {
			if err := scSvc.PruneEnrollments(ctx); err != nil {
				return err //nolint:wrapcheck // already wrapped.
			}
			return scSvc.Publish(ctx) //nolint:wrapcheck // already wrapped.
		})
		queue.Every("smartcard.publish", 5*time.Minute)
	}
	if hydra != nil {
		hydra.OnReady = ssoSvc.Reconcile
		queue.Handle("sso.reconcile", func(ctx context.Context, _ tasks.Task) error {
			ssoSvc.Reconcile(ctx)
			return nil
		})
		queue.Every("sso.reconcile", 10*time.Minute)
	}
	queue.Handle("sso.sessions.purge", func(ctx context.Context, _ tasks.Task) error {
		_, err := ssoSvc.PurgeSessions(ctx)
		return err //nolint:wrapcheck // already wrapped.
	})
	queue.Every("sso.sessions.purge", time.Hour)
	queue.Handle(dc.TaskBootstrap, func(ctx context.Context, _ tasks.Task) error {
		if err := dcSvc.Bootstrap(ctx); err != nil {
			return err //nolint:wrapcheck // already wrapped.
		}
		// Administrators who signed in before the domain existed.
		if err := links.LinkPending(ctx); err != nil {
			log.Warn("linked directory accounts not all created", "err", err)
		}
		// Replicas waiting for the directory.
		if err := dcSvc.AutoInstall(ctx); err != nil {
			log.Warn("automatic controller installation", "err", err)
		}
		return nil
	})

	epSvc := endpoints.New(e.pool, box, queue, log.With("component", "endpoints"))
	epSvc.DirectoryURL = e.cfg.ACME.DirectoryURL
	if rep == nil {
		// The Kerberos service account holds the principals of every
		// name the single sign-on answers on.
		ssoSvc.SetKerberosNames(epSvc.SSOHosts)
		queue.Handle("sso.kerberos.names", func(ctx context.Context, _ tasks.Task) error {
			return ssoSvc.SyncKerberosNames(ctx) //nolint:wrapcheck // wrapped by sso.
		})
		queue.Every("sso.kerberos.names", time.Minute)
		// The primary issues the public certificates and writes its own
		// copy; the companions install them on the other hosts.
		epSvc.LocalDir = publicCertDir(e.cfg)
		epSvc.Register(queue)
		if err := epSvc.SyncLocal(ctx); err != nil {
			log.Warn("public certificates not written for this console", "err", err)
		}
	}

	tlsCfg, caFingerprint, err := consoleTLS(ctx, e.cfg, log)
	if err != nil {
		return err
	}
	if caFingerprint != "" && rep == nil {
		// The replicas' consoles and the internal endpoints present a
		// certificate of the same CA.
		tlsDir := filepath.Join(e.cfg.DataDir, "tls")
		epSvc.InternalCA = func(hostname string) (string, string, time.Time, error) {
			c, err := selftls.Issue(tlsDir, []string{hostname}, time.Now())
			return c.CertPEM, c.KeyPEM, c.NotAfter, err //nolint:wrapcheck // wrapped by endpoints.
		}
		// The controllers' RADIUS servers present a certificate of the CA
		// the computers trust (PEAP).
		radiusSvc.Sign = func(names []string, pub any) (selftls.Signed, error) {
			return selftls.Sign(tlsDir, names, pub, time.Now()) //nolint:wrapcheck // wrapped by radius.
		}
		radiusSvc.CA = func() (string, string, error) { return selftls.CA(tlsDir) } //nolint:wrapcheck // idem.
		// The primary console's own names are never issued to another
		// controller's console.
		own, err := selftls.LeafNames(tlsDir)
		if err != nil {
			log.Warn("names of the console certificate not read", "err", err)
		}
		dcSvc.SetConsoleIssuer(func(names []string) (dcproto.IssuedConsoleCert, error) {
			c, err := selftls.Issue(tlsDir, names, time.Now())
			if err != nil {
				return dcproto.IssuedConsoleCert{}, err //nolint:wrapcheck // wrapped by dc.
			}
			return dcproto.IssuedConsoleCert{CertPEM: c.CertPEM, KeyPEM: c.KeyPEM}, nil
		}, own...)
	}
	if caFingerprint != "" && rep == nil {
		// Computers trust the internal CA: the console and the internal
		// endpoints are then recognised by browsers and tools.
		ca, err := os.ReadFile(filepath.Join(e.cfg.DataDir, "tls", "ca.crt"))
		if err != nil {
			return fmt.Errorf("internal CA: %w", err)
		}
		devSvc.TrustedCAs = []string{string(ca)}
	}

	var ssoProxy http.Handler
	if hydra != nil {
		ssoProxy = hydra.Proxy()
	}
	// Names restricted to the single sign-on: the primary reads its
	// endpoints, a replica the markers its companion writes.
	ssoHosts := func(ctx context.Context) (map[string]bool, error) {
		hosts := pubcert.SSOHosts(publicCertDir(e.cfg))
		if rep != nil {
			return hosts, nil
		}
		names, err := epSvc.SSOHosts(ctx)
		if err != nil {
			return hosts, err //nolint:wrapcheck // wrapped by endpoints.
		}
		for _, h := range names {
			hosts[h] = true
		}
		return hosts, nil
	}
	// New versions published in the APT repository (shown in the console).
	var upd *updates.Checker
	if e.cfg.Updates.Check {
		upd = &updates.Checker{
			Repository: e.cfg.Updates.Repository, Suite: "trixie", Arch: runtime.GOARCH, Version: version,
			Log: log.With("component", "updates"),
		}
	}
	// Join commands pin the internal CA only for the names the console's
	// own certificate covers (automatic TLS).
	var consoleCovers func(string) bool
	if e.cfg.HTTP.TLS.Auto {
		tlsDir := filepath.Join(e.cfg.DataDir, "tls")
		consoleCovers = func(host string) bool { return selftls.Covers(tlsDir, host) }
	}
	// Backups: made by the primary only (the replicas relay the API).
	confDir := ""
	if *cfgPath != "" {
		confDir = filepath.Dir(*cfgPath)
	}
	backupSvc := backup.New(e.pool, box, backup.Paths{DataDir: e.cfg.DataDir, ConfigDir: confDir, DatabaseURL: e.cfg.Database.URL},
		log.With("component", "backup"))
	backupSvc.Version = version
	mailSvc := mail.New(e.pool, box)
	// E-mails asked for at enrollment, with a link to the console.
	devSvc.Mail, devSvc.ConsoleURL = mailSvc, e.cfg.HTTP.PublicURL
	elevSvc.Mail, elevSvc.ConsoleURL = mailSvc, e.cfg.HTTP.PublicURL
	// Webhooks: the audit events sent, signed, to the endpoints that
	// subscribe to them; the console's internal CA is trusted.
	hookSvc := webhooks.New(e.pool, box)
	hookSvc.Version = version
	hookSvc.CAFile = filepath.Join(e.cfg.DataDir, "tls", "ca.crt")
	// GELF export (Graylog): events queued by every console, sent by the
	// primary.
	gelfSvc := gelf.New(e.pool)
	gelfSvc.CAFile = hookSvc.CAFile
	gelfSvc.Warn = log.With("component", "gelf").Warn
	// Health alerts, checked by the primary.
	healthSvc := health.New(e.pool)
	healthSvc.Controllers, healthSvc.Version, healthSvc.SSO, healthSvc.GELF = dcSvc.List, version, ssoSvc.Settings, gelfSvc
	if upd != nil {
		healthSvc.Updates = upd.Status
	}
	// Updates installed from the console (primary): its own host through
	// libreds-update.service, the controllers through their companion.
	var upgrades *upgrade.Service
	if rep == nil {
		upgrades = upgrade.New(e.pool, backupSvc, dcSvc, upd, upgrade.Options{
			Version: version, Hostname: shortHostname(),
			RequestPath: filepath.Join(e.cfg.DataDir, pkgupdate.RequestFile),
		}, log.With("component", "upgrade"))
	}
	// Compliance: the audit chain sealed and anchored, retention and the
	// requests of the persons (primary).
	complianceSvc := compliance.New(e.pool, box)
	complianceSvc.Dir = dirSvc
	// Security score: checks of the accounts, the computers and the settings.
	scoreSvc := secscore.New(e.pool)
	scoreSvc.Users, scoreSvc.Groups, scoreSvc.PasswordPolicy = dirSvc.Users, dirSvc.Groups, dirSvc.DomainPasswordPolicy
	scoreSvc.SSO, scoreSvc.MFA, scoreSvc.ConsoleAccounts = ssoSvc.Settings, ssoSvc.MFAOverview, authSvc.AccountsMFA
	scoreSvc.Controllers, scoreSvc.Version = dcSvc.List, version
	if upd != nil {
		scoreSvc.Updates = upd.Status
	}
	srv, err := api.New(api.Options{
		Config: e.cfg, Pool: e.pool, Auth: authSvc, DC: dcSvc, Dir: dirSvc, Queue: queue, Log: log,
		Version: version, Console: web.FS(), CAFingerprint: caFingerprint, ConsoleCovers: consoleCovers, Links: links,
		Replica: rep, Endpoints: epSvc, AppPasswords: appPasswords,
		Devices: devSvc, SSH: sshSvc, SSHKeys: sshKeys, Elevation: elevSvc, AutoGroups: autoSvc, Webhooks: hookSvc, GELF: gelfSvc, Health: healthSvc, RADIUS: radiusSvc, SmartCard: scSvc, Mail: mailSvc, Backups: backupSvc, SSO: ssoSvc, SSOProxy: ssoProxy, SSOHosts: ssoHosts, Updates: upd, Upgrades: upgrades,
		Compliance:      complianceSvc,
		SecurityScore:   scoreSvc,
		CertificatePort: certPort(e.cfg, tlsCfg),
	})
	if err != nil {
		return err
	}
	httpSrv := &http.Server{
		Addr:              e.cfg.HTTP.Listen,
		Handler:           srv.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	// Smart card sign-in: a second listener asks the browsers for a client
	// certificate, so that the console's own port never does.
	var certSrv *http.Server
	if addr := e.cfg.CertificateAddr(); addr != "" && tlsCfg != nil {
		var loginCA func(context.Context) (*x509.Certificate, error)
		if rep == nil {
			loginCA = scSvc.LoginCA
		}
		certSrv = &http.Server{
			Addr:              addr,
			Handler:           srv.CertificateHandler(),
			TLSConfig:         certificateTLS(ctx, tlsCfg, loginCA, log),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
		}
	}

	hydraDone := make(chan struct{})
	if hydra != nil {
		go func() {
			defer close(hydraDone)
			hydra.Run(ctx)
		}()
		if err := ssoSvc.Start(ctx); err != nil {
			log.Warn("single sign-on not started", "err", err)
		}
	} else {
		close(hydraDone)
	}

	if upd != nil {
		go upd.Run(ctx)
	}
	if rep == nil {
		go backupSvc.Run(ctx)
		// Updates under way, followed across the restart they bring.
		go upgrades.Run(ctx)
		// Accounts changed outside LibreDS: their SSH keys follow.
		go sshKeys.Run(ctx, dirSvc, 2*time.Minute, log.Warn)
		// Elevations that ended, requests left unanswered: recorded.
		go elevSvc.Run(ctx, time.Minute, log.Warn)
		// Group members follow their rules (and the changes made outside).
		go autoSvc.Run(ctx, 5*time.Minute, log.Warn)
		// Audit events to the webhooks, retried until they answer.
		go hookSvc.Run(ctx, 2*time.Second, log.Warn)
		// Events to the GELF server.
		go gelfSvc.Run(ctx, 2*time.Second)
		// Audit events sealed into the chain; anchors, retention and the
		// verification once a day.
		go complianceSvc.Run(ctx, 2*time.Second, log.Warn)
		// A snapshot of the security score once a day, for its trend.
		go scoreSvc.Run(ctx, time.Hour, log.Warn)
		// Health alerts, the first check after the companions came back.
		go healthSvc.Run(ctx, 2*time.Minute, time.Minute, log.Warn)
	}

	workerCtx, stopWorkers := context.WithCancel(context.WithoutCancel(ctx))
	workersDone := make(chan struct{})
	go func() {
		defer close(workersDone)
		queue.Run(workerCtx, e.cfg.Workers.Concurrency, e.cfg.Workers.PollInterval, e.cfg.Workers.TaskTimeout)
	}()

	errc := make(chan error, 1)
	go func() {
		var err error
		switch {
		case tlsCfg != nil:
			err = httpSrv.ListenAndServeTLS("", "")
		default:
			err = httpSrv.ListenAndServe()
		}
		errc <- err
	}()
	if certSrv != nil {
		go func() {
			log.Info("smart card sign-in listener", "listen", certSrv.Addr)
			if err := certSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				// The console goes on without it.
				log.Warn("smart card sign-in listener stopped", "listen", certSrv.Addr, "err", err)
			}
		}()
	}

	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err := <-errc:
		stopWorkers()
		<-workersDone
		return fmt.Errorf("http server: %w", err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		log.Warn("http shutdown", "err", err)
	}
	if certSrv != nil {
		_ = certSrv.Shutdown(shutdownCtx)
	}
	stopWorkers()
	<-workersDone
	links.Wait()
	<-hydraDone
	return nil
}

// registerMaintenance wires the built-in periodic tasks.
func registerMaintenance(q *tasks.Queue, a *auth.Service, pool *pgxpool.Pool, log *slog.Logger) {
	q.Handle("sessions.purge", func(ctx context.Context, _ tasks.Task) error {
		n, err := a.PurgeExpiredSessions(ctx)
		if n > 0 {
			log.Debug("expired sessions purged", "count", n)
		}
		return err
	})
	q.Every("sessions.purge", time.Hour)

	q.Handle("tasks.purge", func(ctx context.Context, _ tasks.Task) error {
		if _, err := pool.Exec(ctx, `DELETE FROM tasks WHERE status = 'done' AND finished_at < now() - interval '7 days'`); err != nil {
			return fmt.Errorf("purge tasks: %w", err)
		}
		return nil
	})
	q.Every("tasks.purge", 24*time.Hour)
}

func runMigrate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("migrate", flag.ExitOnError)
	cfgPath := configFlag(fs)
	backupDir := fs.String("backup-dir", "", "pg_dump the database here first when migrations are pending on a non-empty database")
	status := fs.Bool("status", false, "only print the migration status")
	_ = fs.Parse(args)

	e, err := load(ctx, *cfgPath, true)
	if err != nil {
		return err
	}
	defer e.close()
	st, err := db.GetStatus(ctx, e.pool)
	if err != nil {
		return err
	}
	if *status {
		fmt.Printf("applied: %d, pending: %d\n", len(st.Applied), len(st.Pending))
		for _, m := range st.Pending {
			fmt.Printf("  pending %04d_%s\n", m.Version, m.Name)
		}
		return nil
	}
	if len(st.Pending) == 0 {
		fmt.Println("database schema is up to date")
		return nil
	}
	if *backupDir != "" && len(st.Applied) > 0 {
		label := fmt.Sprintf("pre-migration-%04d", st.Applied[len(st.Applied)-1])
		path, err := db.Backup(ctx, e.cfg.Database.URL, *backupDir, label)
		if err != nil {
			return fmt.Errorf("backup before migration failed, nothing was migrated: %w", err)
		}
		fmt.Println("backup written to", path)
	}
	n, err := db.Migrate(ctx, e.pool, e.log)
	if err != nil {
		return err
	}
	if err := rbac.SyncBuiltins(ctx, e.pool); err != nil {
		return err
	}
	fmt.Printf("%d migration(s) applied\n", n)
	return nil
}

func runSetupToken(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("setup-token", flag.ExitOnError)
	cfgPath := configFlag(fs)
	_ = fs.Parse(args)

	e, err := load(ctx, *cfgPath, true)
	if err != nil {
		return err
	}
	defer e.close()
	n, err := auth.CountAccounts(ctx, e.pool)
	if err != nil {
		return err
	}
	if n > 0 {
		return errors.New("setup is already complete: an administrator exists (use \"libreds admin\" to recover access)")
	}
	tok, err := auth.EnsureSetupToken(e.cfg.DataDir)
	if err != nil {
		return err
	}
	fmt.Println(tok)
	return nil
}

const adminUsage = `Usage: libreds admin <action> -username NAME [flags]

Actions (for recovery when no administrator can sign in):
  create          create a global administrator with a one-time password
  reset-password  issue a one-time password and unlock the account
  reset-mfa       remove the TOTP authenticator; it is enrolled again at next sign-in
`

func runAdmin(ctx context.Context, args []string) error {
	if len(args) < 1 {
		fmt.Fprint(os.Stderr, adminUsage)
		os.Exit(2)
	}
	action := args[0]
	fs := flag.NewFlagSet("admin "+action, flag.ExitOnError)
	cfgPath := configFlag(fs)
	username := fs.String("username", "", "account username")
	displayName := fs.String("display-name", "", "display name (create)")
	_ = fs.Parse(args[1:])
	if *username == "" {
		return errors.New("-username is required")
	}
	e, err := load(ctx, *cfgPath, true)
	if err != nil {
		return err
	}
	defer e.close()
	if err := rbac.SyncBuiltins(ctx, e.pool); err != nil {
		return err
	}
	ctx = audit.WithActor(ctx, cliActor())
	minLen := e.cfg.Auth.MinPasswordLength

	switch action {
	case "create":
		password := auth.RandomPassword()
		err = db.InTx(ctx, e.pool, func(tx pgx.Tx) error {
			acc, err := auth.CreateAccount(ctx, tx, auth.NewAccount{
				Username: *username, DisplayName: *displayName, Password: password, MustChangePassword: true,
			}, minLen)
			if err != nil {
				return err
			}
			if err := rbac.SetAccountRoles(ctx, tx, acc.ID, []string{rbac.GlobalAdmin}, ""); err != nil {
				return err
			}
			acc.Roles = []string{rbac.GlobalAdmin}
			return audit.Record(ctx, tx, audit.Entry{
				Action: "admin.create", TargetType: "account", TargetID: acc.ID, TargetName: acc.Username,
				After: acc.AuditView(), Details: map[string]string{"via": "cli"},
			})
		})
		if err != nil {
			return err
		}
		_ = auth.RemoveSetupToken(e.cfg.DataDir)
		fmt.Printf("global administrator %q created\none-time password (change it at first sign-in): %s\n", auth.NormalizeUsername(*username), password)
	case "reset-password":
		password := auth.RandomPassword()
		err = db.InTx(ctx, e.pool, func(tx pgx.Tx) error {
			acc, err := auth.GetAccountByUsername(ctx, tx, *username)
			if err != nil {
				return err
			}
			if err := auth.SetPassword(ctx, tx, acc.ID, acc.Username, password, true, minLen); err != nil {
				return err
			}
			if err := auth.RevokeSessions(ctx, tx, acc.ID, ""); err != nil {
				return err
			}
			return audit.Record(ctx, tx, audit.Entry{
				Action: "admin.reset_password", TargetType: "account", TargetID: acc.ID, TargetName: acc.Username,
				Details: map[string]string{"via": "cli"},
			})
		})
		if err != nil {
			return err
		}
		fmt.Printf("one-time password for %q (change it at first sign-in): %s\n", auth.NormalizeUsername(*username), password)
	case "reset-mfa":
		err = db.InTx(ctx, e.pool, func(tx pgx.Tx) error {
			acc, err := auth.GetAccountByUsername(ctx, tx, *username)
			if err != nil {
				return err
			}
			if err := auth.ResetMFA(ctx, tx, acc.ID); err != nil {
				return err
			}
			return audit.Record(ctx, tx, audit.Entry{
				Action: "admin.reset_mfa", TargetType: "account", TargetID: acc.ID, TargetName: acc.Username,
				Before: map[string]bool{"totp_enabled": acc.TOTPEnabled}, After: map[string]bool{"totp_enabled": false},
				Details: map[string]string{"via": "cli"},
			})
		})
		if err != nil {
			return err
		}
		fmt.Printf("MFA removed for %q: a new authenticator will be enrolled at next sign-in\n", auth.NormalizeUsername(*username))
	default:
		fmt.Fprint(os.Stderr, adminUsage)
		os.Exit(2)
	}
	return nil
}

// dropRoot re-runs a maintenance command as the "libreds" system user
// when started as root (sudo libreds ...): files it creates in the data
// directory stay readable by the service, and the local database accepts
// the connection (peer authentication). Set LIBREDS_KEEP_USER=1 to skip.
func dropRoot() {
	if os.Geteuid() != 0 || os.Getenv("LIBREDS_KEEP_USER") == "1" {
		return
	}
	if _, err := user.Lookup("libreds"); err != nil {
		return
	}
	self, err := os.Executable()
	if err != nil {
		return
	}
	runuser, err := exec.LookPath("runuser")
	if err != nil {
		return
	}
	args := append([]string{"runuser", "-u", "libreds", "--", self}, os.Args[1:]...)
	// Remember who ran the command, for the audit trail.
	invoker := "root"
	if su := os.Getenv("SUDO_USER"); su != "" {
		invoker = su + " (sudo)"
	}
	env := append(os.Environ(), "LIBREDS_KEEP_USER=1", "LIBREDS_INVOKER="+invoker)
	err = syscall.Exec(runuser, args, env) //nolint:gosec // fixed binary, re-executing ourselves.
	fmt.Fprintln(os.Stderr, "libreds: cannot switch to the libreds user:", err)
	os.Exit(1)
}

// cliActor attributes CLI actions to the operating-system user.
func cliActor() audit.Actor {
	name := "unknown"
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	if su := os.Getenv("SUDO_USER"); su != "" {
		name = su + " (sudo)"
	}
	if inv := os.Getenv("LIBREDS_INVOKER"); inv != "" {
		name = inv
	}
	return audit.Actor{Name: "cli:" + name}
}

// shortHostname is this host's name, as the controllers are named.
func shortHostname() string {
	name, err := os.Hostname()
	if err != nil {
		return ""
	}
	short, _, _ := strings.Cut(strings.ToLower(name), ".")
	return short
}
