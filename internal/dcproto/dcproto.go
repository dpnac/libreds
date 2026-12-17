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
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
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
)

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
}

// SysvolTargetPayload is the payload of JobSysvolTarget.
type SysvolTargetPayload struct {
	PrimaryAddress string `json:"primary_address"`
	Secret         string `json:"secret"`
	// Interval between two pulls.
	IntervalSeconds int `json:"interval_seconds"`
}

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
}

// PolicyRequest is the body of POST /dc/policy (companions before 0.5.2
// send none): what the companion supports and its LAPS report.
type PolicyRequest struct {
	Features []string               `json:"features,omitempty"`
	LAPS     *agentproto.LAPSReport `json:"laps,omitempty"`
}
