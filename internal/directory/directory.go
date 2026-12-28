// Package directory defines the directory objects LibreDS manages (users,
// groups, organisational units) and the provider interfaces a directory
// connector implements. The Samba AD connector lives in internal/samba.
package directory

import (
	"context"
	"errors"
	"time"
)

// Errors returned by providers. Implementations wrap them so callers can
// test with errors.Is.
var (
	ErrNotFound       = errors.New("directory object not found")
	ErrExists         = errors.New("directory object already exists")
	ErrPasswordPolicy = errors.New("password rejected by the directory policy")
	ErrNotEmpty       = errors.New("directory container is not empty")
	ErrUnavailable    = errors.New("no domain controller reachable")
	ErrProtected      = errors.New("built-in directory object")
	// ErrInvalidValue: a value the directory cannot store (e.g. a
	// malformed DNS record).
	ErrInvalidValue = errors.New("invalid value")
	// ErrInvalidCredentials: the current password given for a change
	// is wrong.
	ErrInvalidCredentials = errors.New("invalid credentials")
	// ErrParentMissing: the container a deleted object should come back
	// to no longer exists.
	ErrParentMissing = errors.New("parent container missing")
	// ErrLoginTaken: another object uses the sAMAccountName of a deleted
	// object.
	ErrLoginTaken = errors.New("account name taken")
)

// PrincipalTakenError tells that another account holds a service principal name.
// It matches ErrExists.
type PrincipalTakenError struct {
	Principal, Holder string
}

func (e *PrincipalTakenError) Error() string {
	return "service principal " + e.Principal + " held by " + e.Holder
}

// Unwrap makes the error match ErrExists.
func (e *PrincipalTakenError) Unwrap() error { return ErrExists }

// Attribute is one attribute of a directory object, as stored. Kind says
// how Decoded reads the values: "text" (none), "guid", "sid", "time"
// (RFC 3339, "" for never), "flags" (names joined by ", ") or "binary"
// (Values are base64, Decoded gives the size in bytes).
type Attribute struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Values  []string `json:"values"`
	Decoded []string `json:"decoded,omitempty"`
}

// User is a directory user account.
type User struct {
	GUID  string `json:"id"`
	DN    string `json:"dn"`
	Login string `json:"login"` // sAMAccountName
	UPN   string `json:"upn"`
	// SID is the objectSid (S-1-5-21-…), written in smart card
	// certificates for the strong mapping of the KDCs.
	SID         string `json:"sid,omitempty"`
	GivenName   string `json:"given_name"`
	FamilyName  string `json:"family_name"`
	DisplayName string `json:"display_name"`
	Mail        string `json:"mail"`
	// Aliases are the other addresses that deliver to the account
	// (proxyAddresses smtp:).
	Aliases    []string `json:"aliases"`
	Title      string   `json:"title"`
	Department string   `json:"department"`
	Company    string   `json:"company"`
	Office     string   `json:"office"`  // physicalDeliveryOfficeName
	City       string   `json:"city"`    // l
	Country    string   `json:"country"` // co
	// EmployeeType: employee, contractor, intern… (free text).
	EmployeeType string `json:"employee_type"`
	Phone        string `json:"phone"`
	Mobile       string `json:"mobile"`
	Description  string `json:"description"`
	Manager      string `json:"manager,omitempty"` // DN
	// OU is the DN of the container holding the account.
	OU       string   `json:"ou"`
	MemberOf []string `json:"member_of"` // group DNs
	Enabled  bool     `json:"enabled"`
	Locked   bool     `json:"locked"`
	// MustChangePassword is set when the password must be changed at
	// the next logon (pwdLastSet = 0).
	MustChangePassword bool       `json:"must_change_password"`
	PasswordLastSet    *time.Time `json:"password_last_set,omitempty"`
	LastLogon          *time.Time `json:"last_logon,omitempty"`
	Expires            *time.Time `json:"expires,omitempty"`
	// PasswordNeverExpires exempts the account from the maximum password
	// age (DONT_EXPIRE_PASSWORD), as for service accounts.
	PasswordNeverExpires bool `json:"password_never_expires"`
	// PasswordExpires is when the password expires under the policy that
	// applies to the account; nil when it never does.
	PasswordExpires *time.Time `json:"password_expires,omitempty"`
	Created         time.Time  `json:"created"`
	Changed         time.Time  `json:"changed"`
	// Builtin marks critical system accounts (Administrator, krbtgt…).
	Builtin bool `json:"builtin"`
	// ServiceAccount marks an account in an OU of service accounts: no
	// single sign-on, no second factor, a password that stays valid.
	// Set by LibreDS, not read from the directory.
	ServiceAccount bool `json:"service_account,omitempty"`
	// SharedMailbox marks a shared mailbox: a disabled account in the OU
	// of the shared mailboxes. Set by LibreDS.
	SharedMailbox bool `json:"shared_mailbox,omitempty"`
}

// UserInput creates or updates a user. On update, nil fields are left
// unchanged.
type UserInput struct {
	Login       *string `json:"login"`
	UPN         *string `json:"upn"`
	GivenName   *string `json:"given_name"`
	FamilyName  *string `json:"family_name"`
	DisplayName *string `json:"display_name"`
	Mail        *string `json:"mail"`
	// Aliases replace the secondary addresses; nil: unchanged.
	Aliases      *[]string `json:"aliases"`
	Title        *string   `json:"title"`
	Department   *string   `json:"department"`
	Company      *string   `json:"company"`
	Office       *string   `json:"office"`
	City         *string   `json:"city"`
	Country      *string   `json:"country"`
	EmployeeType *string   `json:"employee_type"`
	Phone        *string   `json:"phone"`
	Mobile       *string   `json:"mobile"`
	Description  *string   `json:"description"`
	Manager      *string   `json:"manager"`
	// OU is where a new account is created; on update, use MoveUser.
	OU      *string `json:"ou"`
	Enabled *bool   `json:"enabled"`
	// Expires is when the account stops working; the zero time means
	// never.
	Expires *time.Time `json:"expires"`
	// Password is only read on creation; use SetPassword afterwards.
	Password           string `json:"-"`
	MustChangePassword *bool  `json:"must_change_password"`
	// PasswordNeverExpires is meant for service accounts.
	PasswordNeverExpires *bool `json:"-"`
}

// PrivilegedGroups are the AD groups whose members administer the domain
// or its controllers, in lower case (first RDN of the group DN).
var PrivilegedGroups = []string{
	"domain admins", "enterprise admins", "schema admins", "administrators", "account operators",
	"backup operators", "server operators", "print operators", "group policy creator owners", "dnsadmins",
}

// Group types and scopes.
const (
	GroupSecurity     = "security"
	GroupDistribution = "distribution"

	ScopeGlobal      = "global"
	ScopeDomainLocal = "domain_local"
	ScopeUniversal   = "universal"
)

// Group is a directory group.
type Group struct {
	GUID        string    `json:"id"`
	DN          string    `json:"dn"`
	Name        string    `json:"name"` // sAMAccountName
	Description string    `json:"description"`
	Mail        string    `json:"mail"`
	Aliases     []string  `json:"aliases"`
	Type        string    `json:"type"`
	Scope       string    `json:"scope"`
	OU          string    `json:"ou"`
	ManagedBy   string    `json:"managed_by,omitempty"` // DN
	Members     []string  `json:"members"`              // DNs
	MemberOf    []string  `json:"member_of"`            // DNs
	Created     time.Time `json:"created"`
	Changed     time.Time `json:"changed"`
	Builtin     bool      `json:"builtin"`
	// AutoMembership: an automatic membership rule manages the members.
	// Set by LibreDS.
	AutoMembership bool `json:"auto_membership,omitempty"`
}

// GroupInput creates or updates a group; nil fields are left unchanged.
type GroupInput struct {
	Name        *string   `json:"name"`
	Description *string   `json:"description"`
	Mail        *string   `json:"mail"`
	Aliases     *[]string `json:"aliases"`
	Type        *string   `json:"type"`
	Scope       *string   `json:"scope"`
	OU          *string   `json:"ou"`
	ManagedBy   *string   `json:"managed_by"`
}

// OU is an organisational unit or a built-in container.
type OU struct {
	GUID        string    `json:"id"`
	DN          string    `json:"dn"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Parent      string    `json:"parent"`
	Created     time.Time `json:"created"`
	// Container is true for built-in containers such as CN=Users.
	Container bool `json:"container"`
	Builtin   bool `json:"builtin"`
}

// UserProvider manages user accounts.
type UserProvider interface {
	Users(ctx context.Context) ([]User, error)
	User(ctx context.Context, id string) (User, error)
	CreateUser(ctx context.Context, in UserInput) (User, error)
	UpdateUser(ctx context.Context, id string, in UserInput) (User, error)
	SetPassword(ctx context.Context, id, password string, mustChange bool) error
	Unlock(ctx context.Context, id string) error
	MoveUser(ctx context.Context, id, ou string) (User, error)
	DeleteUser(ctx context.Context, id string) error
}

// GroupProvider manages groups and memberships.
type GroupProvider interface {
	Groups(ctx context.Context) ([]Group, error)
	Group(ctx context.Context, id string) (Group, error)
	CreateGroup(ctx context.Context, in GroupInput) (Group, error)
	UpdateGroup(ctx context.Context, id string, in GroupInput) (Group, error)
	DeleteGroup(ctx context.Context, id string) error
	// AddMembers and RemoveMembers take member DNs (users or groups).
	AddMembers(ctx context.Context, id string, members []string) error
	RemoveMembers(ctx context.Context, id string, members []string) error
}

// OUProvider manages organisational units.
type OUProvider interface {
	OUs(ctx context.Context) ([]OU, error)
	CreateOU(ctx context.Context, name, parent, description string) (OU, error)
	UpdateOU(ctx context.Context, id string, name, description *string) (OU, error)
	MoveOU(ctx context.Context, id, parent string) (OU, error)
	DeleteOU(ctx context.Context, id string) error
}

// Kinds of deleted objects.
const (
	KindUser  = "user"
	KindGroup = "group"
	KindOU    = "ou"
)

// DeletedObject is a user, group or organisational unit deleted from the
// directory and still kept as a tombstone: it can come back with the same
// GUID and SID, but the directory has dropped its other attributes and
// its memberships.
type DeletedObject struct {
	GUID string `json:"id"`
	Kind string `json:"kind"`
	// Name is the value of the RDN (cn or ou) before the deletion.
	Name  string `json:"name"`
	Login string `json:"login,omitempty"` // sAMAccountName
	SID   string `json:"sid,omitempty"`
	// LastKnownParent is the DN of the container that held the object.
	// When that container is deleted too, ParentGUID names it.
	LastKnownParent string `json:"last_known_parent"`
	ParentGUID      string `json:"parent_id,omitempty"`
	// Enabled is the state of a user account when it was deleted.
	Enabled   bool      `json:"enabled"`
	DeletedAt time.Time `json:"deleted_at"`
	// DN is the tombstone's own DN, in CN=Deleted Objects.
	DN string `json:"-"`
}

// RecycleBinProvider lists and restores deleted objects.
type RecycleBinProvider interface {
	DeletedObjects(ctx context.Context) ([]DeletedObject, error)
	DeletedObject(ctx context.Context, id string) (DeletedObject, error)
	// RestoreObject brings a deleted object back under parent with its
	// former name and returns its DN. A user account comes back disabled
	// and without a password. ErrParentMissing, ErrExists (the name is
	// taken there) and ErrLoginTaken tell why it cannot.
	RestoreObject(ctx context.Context, id, parent string) (string, error)
	// TombstoneLifetime is how long the directory keeps a deleted object.
	TombstoneLifetime(ctx context.Context) (time.Duration, error)
}

// Computer is a computer account (a server or workstation joined to the
// domain; domain controllers are not managed here).
type Computer struct {
	GUID        string     `json:"id"`
	DN          string     `json:"dn"`
	Name        string     `json:"name"` // without the trailing $
	DNSHostName string     `json:"dns_host_name"`
	OS          string     `json:"os"`
	OSVersion   string     `json:"os_version"`
	OU          string     `json:"ou"`
	Enabled     bool       `json:"enabled"`
	LastLogon   *time.Time `json:"last_logon,omitempty"`
	Created     time.Time  `json:"created"`
	// Controller marks a domain controller account.
	Controller bool `json:"controller"`
}

// ComputerProvider manages computer accounts.
type ComputerProvider interface {
	// CreateComputer pre-stages an account with a one-time password: the
	// host joins with it (adcli --one-time-password) and replaces it.
	CreateComputer(ctx context.Context, name, ou, password string) (Computer, error)
	Computer(ctx context.Context, name string) (Computer, error)
	// DeleteComputer refuses domain controllers (ErrProtected).
	DeleteComputer(ctx context.Context, name string) error
}

// Directory is everything a directory connector offers.
type Directory interface {
	UserProvider
	GroupProvider
	OUProvider
	// BaseDN is the domain naming context, e.g. DC=entreprise,DC=lan.
	BaseDN() string
}

// DNS record types managed through the console.
const (
	DNSTypeA     = "A"
	DNSTypeAAAA  = "AAAA"
	DNSTypeCNAME = "CNAME"
	DNSTypeTXT   = "TXT"
	DNSTypeSRV   = "SRV"
	DNSTypeMX    = "MX"
	DNSTypeNS    = "NS"
	DNSTypePTR   = "PTR"
	DNSTypeSOA   = "SOA"
)

// DNSZone is a DNS zone stored in the directory.
type DNSZone struct {
	Name string `json:"name"`
	DN   string `json:"dn"`
}

// DNSRecord is one resource record. Value uses the presentation format:
// "10.0.0.1", "host.zone", "10 mail.zone" (MX), "0 100 389 dc1.zone"
// (SRV), the text itself (TXT).
type DNSRecord struct {
	Name  string `json:"name"` // relative to the zone; "@" for the apex
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl"`
	// Dynamic records were registered by clients (dynamic updates).
	Dynamic bool `json:"dynamic"`
}

// DNSProvider manages the DNS zones the directory hosts.
type DNSProvider interface {
	DNSZones(ctx context.Context) ([]DNSZone, error)
	DNSRecords(ctx context.Context, zone string) ([]DNSRecord, error)
	AddDNSRecord(ctx context.Context, zone string, r DNSRecord) error
	DeleteDNSRecord(ctx context.Context, zone string, r DNSRecord) error
}

// PasswordPolicy is a password and lockout policy: the domain's, or a
// fine-grained one (password settings object, PSO) applied to groups.
// Durations are whole days or minutes; 0 means never (expiry), none
// (minimum age) or until an administrator unlocks (lockout).
type PasswordPolicy struct {
	// ID is the GUID of a fine-grained policy; empty for the domain's.
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
	// Precedence orders fine-grained policies: the lowest wins.
	Precedence int `json:"precedence,omitempty"`
	// AppliesTo lists the DNs of the groups a fine-grained policy is for.
	AppliesTo          []string `json:"applies_to,omitempty"`
	MinLength          int      `json:"min_length"`
	Complexity         bool     `json:"complexity"`
	History            int      `json:"history"`
	MaxAgeDays         int      `json:"max_age_days"`
	MinAgeDays         int      `json:"min_age_days"`
	LockoutThreshold   int      `json:"lockout_threshold"`
	LockoutMinutes     int      `json:"lockout_minutes"`
	ObservationMinutes int      `json:"observation_minutes"`
}

// PasswordPolicyProvider reads and changes the password policies.
type PasswordPolicyProvider interface {
	DomainPasswordPolicy(ctx context.Context) (PasswordPolicy, error)
	SetDomainPasswordPolicy(ctx context.Context, p PasswordPolicy) error
	FineGrainedPolicies(ctx context.Context) ([]PasswordPolicy, error)
	FineGrainedPolicy(ctx context.Context, id string) (PasswordPolicy, error)
	CreateFineGrainedPolicy(ctx context.Context, p PasswordPolicy) (PasswordPolicy, error)
	UpdateFineGrainedPolicy(ctx context.Context, id string, p PasswordPolicy) (PasswordPolicy, error)
	DeleteFineGrainedPolicy(ctx context.Context, id string) error
}
