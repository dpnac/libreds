// Package dcproto defines the messages exchanged between the LibreDS server
// and the libreds-dc companion running on each domain controller.
//
// The companion enrolls once with a one-time token, then authenticates with
// its secret as a bearer token. It pulls jobs (POST /dc/poll), runs them and
// reports the outcome (POST /dc/jobs/{id}/result); it also reports its
// health periodically (POST /dc/heartbeat). Nothing connects to the
// controller: it only needs to reach the console over HTTPS.
package dcproto

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/pkgupdate"
)

// Job kinds.
const (
	// JobProvision creates the domain on the primary controller.
	JobProvision = "provision"
	// JobJoin joins a replica to the domain.
	JobJoin = "join"
	// JobSysvolSource exposes SYSVOL read-only over rsync on the primary.
	JobSysvolSource = "sysvol_source"
	// JobSysvolTarget makes a replica pull SYSVOL from the primary.
	JobSysvolTarget = "sysvol_target"
	// JobBindAddress limits an installed controller's Samba to its
	// declared address (controllers installed before it was the default).
	JobBindAddress = "bind_address"
	// JobConsoleCerts installs the public endpoints' certificates for the
	// LibreDS console running on the controller's host, if any.
	JobConsoleCerts = "console_certs"
	// JobReplicate makes the controller pull its partitions from a partner
	// at once (samba-tool drs replicate); companions 0.17.0 and later.
	JobReplicate = "replicate"
	// JobFSMOTransfer moves the five FSMO roles to the controller
	// (samba-tool fsmo transfer --role=all); companions 0.17.0 and later.
	JobFSMOTransfer = "fsmo_transfer"
	// JobUpdate upgrades the LibreDS packages of the controller's host
	// (UpdatePayload); companions 0.18.0 and later. The job only starts
	// the update, in a unit of its own: Health.Update follows it.
	JobUpdate = "update"
)

// UpdateJobsVersion is the first companion that runs JobUpdate.
const UpdateJobsVersion = "0.18.0"

// UpdatePayload is the payload of JobUpdate.
type UpdatePayload struct {
	// RunID numbers the update on the console.
	RunID int64 `json:"run_id"`
	// Version is the Debian version to install.
	Version string `json:"version"`
}

// TopologyJobsVersion is the first companion that runs JobReplicate and
// JobFSMOTransfer.
const TopologyJobsVersion = "0.17.0"

// ReplicatePayload names the partner to pull from and the partitions
// (naming contexts) to replicate.
type ReplicatePayload struct {
	Source         string   `json:"source"`
	NamingContexts []string `json:"naming_contexts"`
}

// PinnedALPN is offered (with http/1.1) by the clients that pin the
// console's internal certificate authority: the companions and the
// replicas' consoles. The console then presents its internal certificate
// even when the host name has a public one (Let's Encrypt).
const PinnedALPN = "libreds-pinned"

// ConsoleCert is a public endpoint's certificate and key (PEM).
type ConsoleCert struct {
	Hostname string `json:"hostname"`
	CertPEM  string `json:"cert_pem"`
	KeyPEM   string `json:"key_pem"`
	// Service is the endpoint's service; "sso" restricts the name to the
	// single sign-on (no administration console).
	Service string `json:"service,omitempty"`
}

// ConsoleCertsPayload is the payload of JobConsoleCerts: the full set of
// certificates (names missing from it are removed).
type ConsoleCertsPayload struct {
	Generation int64         `json:"generation"`
	Certs      []ConsoleCert `json:"certs"`
	// Console, when set, is the certificate of the console of the
	// controller's host issued by the primary's internal CA, the one the
	// computers trust: browsers then trust a replica's console too.
	Console *IssuedConsoleCert `json:"console,omitempty"`
}

// IssuedConsoleCert is a console certificate issued by the primary's
// internal CA (chain then key, PEM).
type IssuedConsoleCert struct {
	Names   []string `json:"names"`
	CertPEM string   `json:"cert_pem"`
	KeyPEM  string   `json:"key_pem"`
}

// EnrollRequest is sent once, with the token shown in the console.
type EnrollRequest struct {
	Token    string `json:"token"`
	Hostname string `json:"hostname"`
	Facts    Facts  `json:"facts"`
}

// BindRevision numbers the repairs of the bind job: raised with a
// migration resetting samba_bound, so that the console waits for an
// upgraded companion instead of marking the controller bound after an
// older one ran the job.
const BindRevision = 2

// Facts describe the controller host.
type Facts struct {
	OS           string   `json:"os"`
	Kernel       string   `json:"kernel"`
	Arch         string   `json:"arch"`
	SambaVersion string   `json:"samba_version"`
	Addresses    []string `json:"addresses"`
	Companion    string   `json:"companion_version"`
	// Console is the version of the libreds package installed on the
	// host (its console), if any.
	Console string `json:"console_version,omitempty"`
	// BindRevision is the version of the bind job this companion runs
	// (BindRevision of its dcproto).
	BindRevision int `json:"bind_revision,omitempty"`
	// Provisioned is the realm of an existing Samba AD configuration,
	// if any.
	Provisioned string `json:"provisioned,omitempty"`
	// ConsoleNames are the names of the LibreDS console of this host
	// (those of its automatic certificate), if any: the primary issues
	// the console a certificate for them.
	ConsoleNames []string `json:"console_names,omitempty"`
	// SysvolTLS: the companion copies SYSVOL through TLS (0.7.3, see
	// SysvolSourcePayload.TLS).
	SysvolTLS bool `json:"sysvol_tls,omitempty"`
}

// EnrollResponse carries the companion's long-lived secret.
type EnrollResponse struct {
	ControllerID string `json:"controller_id"`
	Role         string `json:"role"`
	Secret       string `json:"secret"`
}

// Job is a unit of work for the companion.
type Job struct {
	ID      int64           `json:"id"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
}

// ProvisionPayload is the payload of JobProvision.
type ProvisionPayload struct {
	Realm         string `json:"realm"`      // ENTREPRISE.LAN
	Domain        string `json:"domain"`     // NetBIOS name
	DNSDomain     string `json:"dns_domain"` // entreprise.lan
	Hostname      string `json:"hostname"`
	Address       string `json:"address"`
	AdminPassword string `json:"admin_password"`
}

// BindPayload is the payload of JobBindAddress.
type BindPayload struct {
	Address   string `json:"address"`
	Hostname  string `json:"hostname"`
	DNSDomain string `json:"dns_domain"`
}

// JoinPayload is the payload of JobJoin.
type JoinPayload struct {
	Realm           string `json:"realm"`
	Domain          string `json:"domain"`
	DNSDomain       string `json:"dns_domain"`
	Hostname        string `json:"hostname"`
	Address         string `json:"address"`
	PrimaryHostname string `json:"primary_hostname"`
	PrimaryAddress  string `json:"primary_address"`
	User            string `json:"user"`
	Password        string `json:"password"`
}

// SysvolUser is the rsync user of the SYSVOL module.
const SysvolUser = "libreds-sysvol"

// SysvolSourcePayload is the payload of JobSysvolSource.
type SysvolSourcePayload struct {
	// Replicas are the addresses allowed to pull.
	Replicas []string `json:"replicas"`
	Secret   string   `json:"secret"`
	// TLS: the rsync module listens on the loopback only (port
	// SysvolLocalPort) and the companion serves it on SysvolPort through
	// TLS, the replica and the primary proving to each other that they
	// know Secret, bound to the TLS session. Set once the primary and
	// every replica announce Facts.SysvolTLS.
	TLS bool `json:"tls,omitempty"`
}

// SysvolTargetPayload is the payload of JobSysvolTarget.
type SysvolTargetPayload struct {
	PrimaryAddress string `json:"primary_address"`
	Secret         string `json:"secret"`
	// Interval between two pulls.
	IntervalSeconds int `json:"interval_seconds"`
	// TLS: pull through the companion's TLS tunnel (SysvolSourcePayload.TLS).
	TLS bool `json:"tls,omitempty"`
}

// Ports of the SYSVOL copy: the primary's companion serves SysvolPort
// (rsync's) through TLS and relays to the rsync module on the loopback.
const (
	SysvolPort      = 873
	SysvolLocalPort = 8873
)

// JobResult reports how a job ended.
type JobResult struct {
	OK bool `json:"ok"`
	// Output is the redacted log of the commands run.
	Output string `json:"output"`
	Error  string `json:"error,omitempty"`
	// CACert is the PEM CA certificate of the LDAPS listener, for
	// provision and join.
	CACert string `json:"ca_cert,omitempty"`
}

// Health is reported by the companion every few minutes.
type Health struct {
	CheckedAt    time.Time `json:"checked_at"`
	SambaRunning bool      `json:"samba_running"`
	SambaVersion string    `json:"samba_version,omitempty"`
	// FSMO lists the FSMO roles held by this controller.
	FSMO        []string      `json:"fsmo,omitempty"`
	Replication []ReplLink    `json:"replication,omitempty"`
	Sysvol      *SysvolStatus `json:"sysvol,omitempty"`
	Errors      []string      `json:"errors,omitempty"`
	// Facts refresh the ones sent at enrollment (versions after an
	// upgrade); they are stored apart from the health.
	Facts *Facts `json:"facts,omitempty"`
	// Update is the last update of the host's LibreDS packages (JobUpdate).
	Update *pkgupdate.Status `json:"update,omitempty"`
}

// ReplLink is one inbound replication link (samba-tool drs showrepl).
type ReplLink struct {
	Partner       string     `json:"partner"`
	NamingContext string     `json:"naming_context"`
	OK            bool       `json:"ok"`
	LastSuccess   *time.Time `json:"last_success,omitempty"`
	Failures      int        `json:"failures"`
	Error         string     `json:"error,omitempty"`
	// Pending: no failure, but no replication yet either (a link just
	// created, before its first periodic pull).
	Pending bool `json:"pending,omitempty"`
}

// SysvolStatus is the state of the SYSVOL synchronisation.
type SysvolStatus struct {
	Role     string     `json:"role"` // source or target
	LastSync *time.Time `json:"last_sync,omitempty"`
	OK       bool       `json:"ok"`
	Error    string     `json:"error,omitempty"`
}

// LocalEnrollmentFile is written by the console, in its data directory,
// when the setup wizard declares this very machine as a controller: the
// companion installed on it enrolls by itself (libreds-dc-enroll.path).
const LocalEnrollmentFile = "dc-enroll.json"

// LocalEnrollment is the content of LocalEnrollmentFile.
type LocalEnrollment struct {
	URL   string `json:"url"`
	Token string `json:"token"`
	// CAFile is the console's internal CA (automatic TLS), if any.
	CAFile string `json:"ca_file,omitempty"`
}

// SudoGrant lets the members of a domain group run any command as root.
type SudoGrant struct {
	Group      string `json:"group"` // lower case, without the domain
	NoPassword bool   `json:"no_password,omitempty"`
}

// Policy is what the console wants applied on every controller
// (POST /dc/policy): the sudo rules that apply to all servers.
type Policy struct {
	NetBIOS string      `json:"netbios"`
	Sudo    []SudoGrant `json:"sudo"`
	// LAPS asks for a new root password; LAPSAck acknowledges the report
	// sent (see agentproto.SyncResponse).
	LAPS    *agentproto.LAPSRequest `json:"laps,omitempty"`
	LAPSAck string                  `json:"laps_ack,omitempty"`
	// RADIUS configures FreeRADIUS (nil: RADIUS off, or a console before
	// 0.7.0).
	RADIUS *RADIUS `json:"radius,omitempty"`
	// TACACS configures the TACACS+ server of the companion (nil: off, or
	// a console before 0.7.5).
	TACACS *TACACS `json:"tacacs,omitempty"`
	// SmartCard configures PKINIT in the KDC (nil: smart cards off, or a
	// console before 0.8.0).
	SmartCard *SmartCard `json:"smartcard,omitempty"`
	// Backup asks for an offline backup of the directory (nil: none
	// wanted, or a console before 0.10.0).
	Backup *BackupRequest `json:"backup,omitempty"`
}

// FeatureBackup is announced by companions that back up the directory.
const FeatureBackup = "backup"

// BackupRequest asks the companion for "samba-tool domain backup
// offline", sent with POST /dc/backup/{run}/chunk?offset= (raw bytes, at
// most ChunkSize each) then POST /dc/backup/{run}/done (BackupDone).
type BackupRequest struct {
	Run       int64 `json:"run"`
	ChunkSize int   `json:"chunk_size"`
}

// BackupDone ends an upload: the whole file's size and SHA-256, or the
// error that prevented the backup.
type BackupDone struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Error  string `json:"error,omitempty"`
}

// FeatureSmartCard is announced by companions that configure PKINIT.
const FeatureSmartCard = "smartcard"

// SmartCard is what the KDC needs for smart card logon (PKINIT).
type SmartCard struct {
	// Revision changes whenever the authority or the CRL does.
	Revision string `json:"revision"`
	// CA is the smart card authority (PEM): the KDC trusts the user
	// certificates it issued.
	CA string `json:"ca"`
	// CRL is its revocation list (DER).
	CRL []byte `json:"crl"`
	// Certificate is the KDC certificate (PEM) signed for the request the
	// companion sent (SmartCardReport.CSR), when a new one is needed.
	Certificate string `json:"certificate,omitempty"`
}

// SmartCardReport is the state of PKINIT on the controller.
type SmartCardReport struct {
	// Revision is the configuration applied (SmartCard.Revision).
	Revision string `json:"revision,omitempty"`
	Error    string `json:"error,omitempty"`
	// Certificate is the KDC certificate in use (PEM); CSR a request for
	// the KDC key (PEM), signed again when the certificate must change.
	Certificate string `json:"certificate,omitempty"`
	CSR         string `json:"csr,omitempty"`
}

// FeatureRADIUS is announced by companions that configure FreeRADIUS.
const FeatureRADIUS = "radius"

// RADIUS is the FreeRADIUS configuration of the controllers.
type RADIUS struct {
	// Revision changes whenever what follows does.
	Revision string `json:"revision"`
	// Domain is the AD DNS domain (lower case); NetBIOS is in Policy.
	Domain  string         `json:"domain"`
	Clients []RADIUSClient `json:"clients"`
	// Rules are evaluated in order: the first one whose clients include
	// the request's and whose members include the user gives access.
	Rules []RADIUSRule `json:"rules"`
	// Certificate is the server certificate (leaf, then CA) signed for
	// the key the companion reported (RADIUSReport.PublicKey), when a new
	// one is needed; CA is the CA the computers trust (internal CA).
	Certificate string `json:"certificate,omitempty"`
	CA          string `json:"ca,omitempty"`
	// ClientCA is the smart card authority (PEM): EAP-TLS accepts the
	// certificates it issued that Certificates lists (the current ones of
	// the active cards); empty: EAP-TLS is off.
	ClientCA     string              `json:"client_ca,omitempty"`
	Certificates []RADIUSCertificate `json:"certificates,omitempty"`
}

// RADIUSCertificate is a certificate EAP-TLS accepts, and its account.
type RADIUSCertificate struct {
	Serial string `json:"serial"` // CertificateSerial
	Login  string `json:"login"`  // lower case
}

// CertificateSerial writes a certificate serial number as EAP-TLS
// compares them: hexadecimal, lower case, without separators nor leading
// zeros ("" for a malformed one).
func CertificateSerial(s string) string {
	s = strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(strings.ReplaceAll(s, ":", ""), "0x"), "0X"))
	if s == "" || strings.ContainsFunc(s, func(r rune) bool { return !strings.ContainsRune("0123456789abcdef", r) }) {
		return ""
	}
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

// RADIUSServerNames are the names of a controller's RADIUS certificate:
// the name the computers check (radius.<domain>), then the host's.
func RADIUSServerNames(hostname, domain string) []string {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	names := []string{"radius." + domain}
	h := strings.ToLower(strings.TrimSuffix(hostname, "."))
	if h != "" && !strings.Contains(h, ".") && domain != "" {
		h += "." + domain
	}
	if h != "" && h != names[0] {
		names = append(names, h)
	}
	return names
}

// RADIUSClient is a network device allowed to query the controllers.
type RADIUSClient struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address"` // IP address or CIDR network
	Secret  string `json:"secret"`
	// RequireMessageAuthenticator: requests without Message-Authenticator
	// are dropped (BlastRADIUS); otherwise FreeRADIUS' "auto" mode.
	RequireMessageAuthenticator bool `json:"require_message_authenticator,omitempty"`
}

// RADIUSRule gives access to some users through some clients.
type RADIUSRule struct {
	Name    string   `json:"name"`
	Clients []string `json:"clients"` // client IDs; empty: all
	// Members are the logins (lower case) of the enabled accounts in the
	// rule's groups, nested groups included.
	Members []string `json:"members"`
	VLAN    string   `json:"vlan,omitempty"`
}

// RADIUSReport is the state of FreeRADIUS on the controller, sent with
// the policy request.
type RADIUSReport struct {
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Version   string `json:"version,omitempty"`
	// Revision is the configuration applied (RADIUS.Revision).
	Revision string `json:"revision,omitempty"`
	Error    string `json:"error,omitempty"`
	// PublicKey is the server's TLS key (PEM, PKIX); the console signs a
	// certificate for it when CertNotAfter is near or CertCA is not its CA.
	PublicKey    string     `json:"public_key,omitempty"`
	CertNotAfter *time.Time `json:"cert_not_after,omitempty"`
	// CertCA is the SHA-256 of the CA certificate that issued the
	// server certificate (empty: self-signed); CertSHA256 that of the
	// server certificate.
	CertCA     string        `json:"cert_ca,omitempty"`
	CertSHA256 string        `json:"cert_sha256,omitempty"`
	Events     []RADIUSEvent `json:"events,omitempty"`
}

// RADIUSEvent is an authentication handled by the controller.
type RADIUSEvent struct {
	At     time.Time `json:"at"`
	Client string    `json:"client"` // client ID
	User   string    `json:"user"`
	MAC    string    `json:"mac,omitempty"`
	Method string    `json:"method"` // peap, pap, mschap, tls
	Result string    `json:"result"` // accept, reject
	Reason string    `json:"reason,omitempty"`
	Rule   string    `json:"rule,omitempty"`
	VLAN   string    `json:"vlan,omitempty"`
}

// RADIUS event results and reasons.
const (
	RADIUSAccept = "accept"
	RADIUSReject = "reject"

	ReasonPassword = "bad_password"
	ReasonDisabled = "account_disabled"
	ReasonLocked   = "account_locked"
	ReasonExpired  = "password_expired"
	ReasonAccount  = "account_expired"
	ReasonNoRule   = "no_rule"
	ReasonUnknown  = "unknown_user"
	ReasonError    = "error"
	// ReasonCertificate: an EAP-TLS certificate that is not the current one
	// of an active card.
	ReasonCertificate = "certificate_refused"
)

// PolicyRequest is the body of POST /dc/policy (companions before 0.5.2
// send none): what the companion supports and its LAPS report.
type PolicyRequest struct {
	Features []string               `json:"features,omitempty"`
	LAPS     *agentproto.LAPSReport `json:"laps,omitempty"`
	RADIUS   *RADIUSReport          `json:"radius,omitempty"`
	TACACS   *TACACSReport          `json:"tacacs,omitempty"`
	// SmartCard is sent by companions that announce FeatureSmartCard.
	SmartCard *SmartCardReport `json:"smartcard,omitempty"`
}

// ConsoleURL checks the console's address given at enrollment and returns
// it without a trailing slash: https://, or http:// on the loopback only
// (the console installed on the same host), so that the enrollment token
// and the machine's secret never cross the network in clear.
func ConsoleURL(raw string) (string, error) {
	s := strings.TrimSuffix(strings.TrimSpace(raw), "/")
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("adresse de la console invalide %q : https://nom attendu", raw)
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", fmt.Errorf("adresse de la console %q : http:// n'est accepté que sur cette machine (127.0.0.1, localhost) ; utilisez https://", raw)
		}
	}
	return s, nil
}
