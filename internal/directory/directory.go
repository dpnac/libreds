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
)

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
	Title       string `json:"title"`
	Department  string `json:"department"`
	Phone       string `json:"phone"`
	Mobile      string `json:"mobile"`
	Description string `json:"description"`
	Manager     string `json:"manager,omitempty"` // DN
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
	Created            time.Time  `json:"created"`
	Changed            time.Time  `json:"changed"`
	// Builtin marks critical system accounts (Administrator, krbtgt…).
	Builtin bool `json:"builtin"`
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
	Title       *string `json:"title"`
	Department  *string `json:"department"`
	Phone       *string `json:"phone"`
	Mobile      *string `json:"mobile"`
	Description *string `json:"description"`
	Manager     *string `json:"manager"`
	// OU is where a new account is created; on update, use MoveUser.
	OU      *string    `json:"ou"`
	Enabled *bool      `json:"enabled"`
	Expires *time.Time `json:"expires"`
	// Password is only read on creation; use SetPassword afterwards.
	Password           string `json:"-"`
	MustChangePassword *bool  `json:"must_change_password"`
	// PasswordNeverExpires is meant for service accounts.
	PasswordNeverExpires *bool `json:"-"`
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
	Type        string    `json:"type"`
	Scope       string    `json:"scope"`
	OU          string    `json:"ou"`
	ManagedBy   string    `json:"managed_by,omitempty"` // DN
	Members     []string  `json:"members"`              // DNs
	MemberOf    []string  `json:"member_of"`            // DNs
	Created     time.Time `json:"created"`
	Changed     time.Time `json:"changed"`
	Builtin     bool      `json:"builtin"`
}

// GroupInput creates or updates a group; nil fields are left unchanged.
type GroupInput struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	Mail        *string `json:"mail"`
	Type        *string `json:"type"`
	Scope       *string `json:"scope"`
	OU          *string `json:"ou"`
	ManagedBy   *string `json:"managed_by"`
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
