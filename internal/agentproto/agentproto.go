// Package agentproto holds the messages exchanged between libreds-agent
// (on a Linux server or a Windows computer joined to the domain) and the LibreDS API. It has no
// dependency so that the agent stays small.
package agentproto

// Token prefixes.
const (
	// EnrollPrefix starts an enrollment token created in the console.
	EnrollPrefix = "lds_enr_"
	// DevicePrefix starts the secret a device authenticates with.
	DevicePrefix = "lds_dev_"
)

// SyncInterval is how often, in seconds, the agent asks for its policy.
const SyncInterval = 60

// Platforms.
const (
	PlatformLinux   = "linux"
	PlatformWindows = "windows"
)

// Facts describe the computer, as reported by the agent.
type Facts struct {
	// Platform is linux or windows (empty: an agent older than 0.3.0,
	// on Linux).
	Platform     string   `json:"platform,omitempty"`
	Hostname     string   `json:"hostname"` // short host name
	FQDN         string   `json:"fqdn"`
	OS           string   `json:"os"` // PRETTY_NAME of os-release, or the Windows edition
	OSID         string   `json:"os_id"`
	OSVersion    string   `json:"os_version"`
	Kernel       string   `json:"kernel"`
	Arch         string   `json:"arch"`
	AgentVersion string   `json:"agent_version"`
	Addresses    []string `json:"addresses"`
	// Features the agent supports (FeatureLAPS).
	Features []string `json:"features,omitempty"`
	// SSHPassword tells whether the OpenSSH server accepts passwords
	// (password or keyboard-interactive through PAM, outside Match
	// blocks): SSHPasswordAllowed, SSHPasswordRefused, empty when unknown
	// (no sshd, an agent older than 0.11.2, Windows).
	SSHPassword string `json:"ssh_password,omitempty"`
}

// Values of Facts.SSHPassword.
const (
	SSHPasswordAllowed = "allowed"
	SSHPasswordRefused = "refused"
)

// FeatureLAPS means the agent changes the local administrator password.
const FeatureLAPS = "laps"

// FeatureSSHKeys means the agent writes the SSH public keys of directory
// accounts where sshd reads them (Policy.SSHKeys).
const FeatureSSHKeys = "ssh_keys"

// FeatureElevation means the agent applies temporary elevations
// (Policy.Elevations): sudo on Linux, the Administrators group on Windows.
const FeatureElevation = "elevation"

// FeatureSelfUpdate means the agent installs a newer version of itself
// when the console asks (SyncResponse.Update, agents 0.23.0 and later):
// the MSI served by the console on Windows, APT on Linux.
const FeatureSelfUpdate = "self_update"

// RestartRequired is the error an agent reports while the domain join
// waits for the computer's restart: a step, not a failure.
const RestartRequired = "redémarrage requis pour terminer la jonction au domaine" //nolint:misspell // French.

// EnrollRequest is sent once, with a token from the console.
type EnrollRequest struct {
	Token string `json:"token"`
	Facts Facts  `json:"facts"`
}

// Controller is a domain controller the server talks to.
type Controller struct {
	Hostname string `json:"hostname"` // fully qualified
	Address  string `json:"address"`
}

// Domain describes the Active Directory domain.
type Domain struct {
	Name        string       `json:"name"`  // DNS name, lower case
	Realm       string       `json:"realm"` // Kerberos realm, upper case
	NetBIOS     string       `json:"netbios"`
	Controllers []Controller `json:"controllers"`
}

// SudoGrant lets the members of a group run any command as root.
type SudoGrant struct {
	Group      string `json:"group"` // group name, lower case
	NoPassword bool   `json:"no_password"`
}

// Policy is what the agent applies on the server. The agent rewrites its
// files whenever Revision changes.
type Policy struct {
	Revision string `json:"revision"`
	Domain   Domain `json:"domain"`
	// ShortNames: accounts are known by their name alone (alice) rather
	// than alice@domain.
	ShortNames bool `json:"short_names"`
	// LoginGroups may open a session (SSH, console). Empty: no directory
	// account may.
	LoginGroups []string    `json:"login_groups"`
	Sudo        []SudoGrant `json:"sudo"`
	// TrustedCAs are certificates (PEM) the computer trusts as root
	// authorities: the console's internal CA. The agent removes those it
	// added once they leave the list.
	TrustedCAs []string `json:"trusted_cas,omitempty"`
	// IntegratedAuthHosts are the names the computer's browsers may send
	// the session's Kerberos ticket to (the single sign-on name): Edge,
	// Chrome and Chromium allow lists. The agent removes the names it
	// added once they leave the list.
	IntegratedAuthHosts []string `json:"integrated_auth_hosts,omitempty"`
	// SSH is set when the console's SSH certificate authority is enabled
	// (Linux agents 0.6.0 and later).
	SSH *SSHPolicy `json:"ssh,omitempty"`
	// SmartCard is set when smart card logon is enabled (agents 0.8.0
	// and later).
	SmartCard *SmartCardPolicy `json:"smartcard,omitempty"`
	// SSHKeys are the public keys of directory accounts, sent to agents
	// announcing FeatureSSHKeys (0.10.2 and later); the agent removes the
	// files of accounts that leave the list.
	SSHKeys []SSHUserKeys `json:"ssh_keys,omitempty"`
	// Elevations are the temporary administrator rights approved for
	// accounts on this computer, sent to agents announcing
	// FeatureElevation (0.11.0 and later). The agent drops each one at
	// Until by its own clock, even while the console is out of reach.
	Elevations []Elevation `json:"elevations,omitempty"`
}

// Elevation gives an account sudo (Linux) or the local Administrators
// group (Windows) until a time.
type Elevation struct {
	// User is the login, lower case, without the domain: the agent adds
	// it unless ShortNames (Linux) or prefixes the NetBIOS name (Windows).
	User string `json:"user"`
	// NoPassword: sudo does not ask for the password (Linux).
	NoPassword bool `json:"no_password,omitempty"`
	// Until is the end, RFC 3339 in UTC.
	Until string `json:"until"`
}

// SSHUserKeys are the authorized_keys lines of one directory account.
type SSHUserKeys struct {
	// User is the login, lower case, without the domain: the agent adds
	// it unless ShortNames.
	User string   `json:"user"`
	Keys []string `json:"keys"`
	// UPN is the account's userPrincipalName, lower case; empty if none.
	// sshd looks the keys up under the name the client logged in with, so
	// the agent also writes them under login@domain, NETBIOS\login and
	// the UPN (0.15.1 and later).
	UPN string `json:"upn,omitempty"`
}

// SmartCardPolicy lets the computer accept smart card logon: the
// authority of the logon certificates and its revocation list.
type SmartCardPolicy struct {
	CA  string `json:"ca"`  // PEM
	CRL []byte `json:"crl"` // DER
}

// SSHPolicy configures sshd for the SSH certificate authority.
type SSHPolicy struct {
	// UserCAKeys sign the user certificates sshd accepts
	// (TrustedUserCAKeys), for directory accounts only.
	UserCAKeys []string `json:"user_ca_keys"`
	// RevokedSerials are user certificates of these CAs revoked before
	// they expire (disabled, deleted or reset accounts): sshd refuses them
	// (RevokedKeys, a KRL the agent writes). Agents 0.7.6 and later.
	RevokedSerials []uint64 `json:"revoked_serials,omitempty"`
}

// SSHHost reports the server's SSH host key and the certificate it has.
type SSHHost struct {
	PublicKey   string `json:"public_key"`            // authorized_keys format
	Certificate string `json:"certificate,omitempty"` // current host certificate, if any
}

// EnrollResponse gives what the agent needs to join the domain.
type EnrollResponse struct {
	DeviceID string `json:"device_id"`
	// Secret authenticates later syncs; the agent keeps it in a file
	// readable by root only.
	Secret string `json:"secret"`
	// ComputerName is the computer account created for the server, and
	// OneTimePassword the password adcli joins with (it is changed during
	// the join).
	ComputerName    string `json:"computer_name"`
	OneTimePassword string `json:"one_time_password"`
	Policy          Policy `json:"policy"`
}

// SyncRequest reports the server's state.
type SyncRequest struct {
	Facts           Facts  `json:"facts"`
	AppliedRevision string `json:"applied_revision"`
	// Error is the last failure applying the policy, empty when it applied.
	Error string `json:"error"`
	// LAPS reports a change of the local administrator password, sent
	// until the console acknowledges it (SyncResponse.LAPSAck).
	LAPS *LAPSReport `json:"laps,omitempty"`
	// SSHHost is sent while the policy has SSH: the console answers with a
	// host certificate when a new one is needed.
	SSHHost *SSHHost `json:"ssh_host,omitempty"`
	// Update reports the agent's last self-update, sent until the console
	// acknowledges it (SyncResponse.UpdateAck).
	Update *UpdateReport `json:"update,omitempty"`
}

// SyncResponse carries the current policy.
type SyncResponse struct {
	Policy   Policy `json:"policy"`
	Interval int    `json:"interval"` // seconds until the next sync
	// LAPS asks for a new local administrator password (agents 0.5.0 and
	// later); nil when none is due.
	LAPS *LAPSRequest `json:"laps,omitempty"`
	// LAPSAck is the nonce of the report the console stored: the agent
	// forgets that password.
	LAPSAck string `json:"laps_ack,omitempty"`
	// SSHHostCertificate is a new host certificate (authorized_keys
	// format) for SSHHost.PublicKey; empty when the current one is good.
	SSHHostCertificate string `json:"ssh_host_certificate,omitempty"`
	// Update asks an agent announcing FeatureSelfUpdate to install a newer
	// version of itself; nil when none is due.
	Update *AgentUpdate `json:"update,omitempty"`
	// UpdateAck is the ID of the update report the console stored.
	UpdateAck string `json:"update_ack,omitempty"`
}

// AgentUpdate asks the agent to update itself to Version: the console's.
type AgentUpdate struct {
	// ID names this attempt; the agent starts each one once.
	ID      string `json:"id"`
	Version string `json:"version"`
	// SHA256 and Size describe the installer the agent downloads from
	// the console (Windows: GET /agent/windows.msi); empty on Linux,
	// where APT installs the package from the configured sources.
	SHA256 string `json:"sha256,omitempty"`
	Size   int64  `json:"size,omitempty"`
}

// States of an update report.
const (
	UpdateRunning = "running"
	UpdateOK      = "ok"
	UpdateFailed  = "failed"
)

// UpdateReport is where an AgentUpdate stands.
type UpdateReport struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	State   string `json:"state"`
	// Error says in French why it failed; Output is the end of the
	// installer's log.
	Error  string `json:"error,omitempty"`
	Output string `json:"output,omitempty"`
}

// LAPSRequest asks the agent to give the local administrator account
// (Windows: the built-in Administrator, RID 500; Linux: root) a new
// random password.
type LAPSRequest struct {
	Nonce string `json:"nonce"`
}

// LAPSReport is the outcome of a LAPSRequest.
type LAPSReport struct {
	Nonce   string `json:"nonce"`
	Account string `json:"account,omitempty"`
	// Password is the new password, empty when Error says why it could
	// not be changed.
	Password string `json:"password,omitempty"`
	SetAt    string `json:"set_at,omitempty"` // RFC 3339
	Error    string `json:"error,omitempty"`
}
