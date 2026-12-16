package samba

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/dpnac/libreds/internal/directory"
)

// userAccountControl flags of computer accounts.
const (
	uacWorkstationTrust = 0x1000
	uacServerTrust      = 0x2000 // domain controller
)

var computerAttrs = []string{
	"objectGUID", "cn", "sAMAccountName", "dNSHostName", "operatingSystem", "operatingSystemVersion",
	"userAccountControl", "lastLogonTimestamp", "whenCreated",
}

func toComputer(e *ldap.Entry) directory.Computer {
	uac := attrInt(e, "userAccountControl")
	return directory.Computer{
		GUID:        guidString(e.GetRawAttributeValue("objectGUID")),
		DN:          e.DN,
		Name:        strings.TrimSuffix(attr(e, "sAMAccountName"), "$"),
		DNSHostName: attr(e, "dNSHostName"),
		OS:          attr(e, "operatingSystem"),
		OSVersion:   attr(e, "operatingSystemVersion"),
		OU:          parentDN(e.DN),
		Enabled:     uac&uacDisabled == 0,
		LastLogon:   fileTime(attr(e, "lastLogonTimestamp")),
		Created:     generalizedTime(attr(e, "whenCreated")),
		Controller:  uac&uacServerTrust != 0,
	}
}

// ComputersOU is where computer accounts go by default.
func (d *Directory) ComputersOU() string { return "CN=Computers," + d.base }

// ValidComputerName reports whether name is a usable NetBIOS computer
// name: 1 to 15 letters, digits and hyphens, not only digits.
func ValidComputerName(name string) bool {
	if len(name) == 0 || len(name) > 15 || strings.HasPrefix(name, "-") || strings.HasSuffix(name, "-") {
		return false
	}
	digits := true
	for _, r := range name {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '-':
			digits = false
		default:
			return false
		}
	}
	return !digits
}

func (d *Directory) computerEntry(c *ldap.Conn, name string) (*ldap.Entry, error) {
	if !ValidComputerName(name) {
		return nil, fmt.Errorf("%w: computer name %q", directory.ErrInvalidValue, name)
	}
	es, err := search(c, d.base, ldap.ScopeWholeSubtree,
		"(&(objectClass=computer)(sAMAccountName="+ldap.EscapeFilter(strings.ToUpper(name)+"$")+"))", computerAttrs)
	if err != nil {
		return nil, err
	}
	if len(es) == 0 {
		return nil, directory.ErrNotFound
	}
	return es[0], nil
}

// Computer implements directory.ComputerProvider.
func (d *Directory) Computer(ctx context.Context, name string) (directory.Computer, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return directory.Computer{}, err
	}
	defer c.Close()
	e, err := d.computerEntry(c, name)
	if err != nil {
		return directory.Computer{}, err
	}
	return toComputer(e), nil
}

// CreateComputer implements directory.ComputerProvider: a workstation
// trust account named NAME$ whose password is the one-time password. An
// existing account is never taken over (ErrExists).
func (d *Directory) CreateComputer(ctx context.Context, name, ou, password string) (directory.Computer, error) {
	if !ValidComputerName(name) {
		return directory.Computer{}, fmt.Errorf("%w: computer name %q", directory.ErrInvalidValue, name)
	}
	if password == "" {
		return directory.Computer{}, errors.New("samba: a one-time password is required")
	}
	if ou == "" {
		ou = d.ComputersOU()
	}
	if !under(ou, d.base) {
		return directory.Computer{}, fmt.Errorf("%w: OU outside the domain", directory.ErrNotFound)
	}
	c, err := d.conn(ctx)
	if err != nil {
		return directory.Computer{}, err
	}
	defer c.Close()
	upper := strings.ToUpper(name)
	if _, err := d.computerEntry(c, upper); err == nil {
		return directory.Computer{}, fmt.Errorf("%w: computer %s", directory.ErrExists, upper)
	} else if !errors.Is(err, directory.ErrNotFound) {
		return directory.Computer{}, err
	}
	// A user or group with the same sAMAccountName would clash too.
	if taken, err := d.loginTaken(c, upper+"$"); err != nil {
		return directory.Computer{}, err
	} else if taken {
		return directory.Computer{}, fmt.Errorf("%w: account %s$", directory.ErrExists, upper)
	}
	req := ldap.NewAddRequest("CN="+ldap.EscapeDN(upper)+","+ou, nil)
	req.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user", "computer"})
	req.Attribute("sAMAccountName", []string{upper + "$"})
	req.Attribute("userAccountControl", []string{strconv.Itoa(uacWorkstationTrust)})
	req.Attribute("unicodePwd", []string{unicodePwd(password)})
	if err := c.Add(req); err != nil {
		return directory.Computer{}, mapErr(err)
	}
	e, err := d.computerEntry(c, upper)
	if err != nil {
		return directory.Computer{}, fmt.Errorf("samba: read back %s: %w", upper, err)
	}
	return toComputer(e), nil
}

// DeleteComputer implements directory.ComputerProvider.
func (d *Directory) DeleteComputer(ctx context.Context, name string) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	e, err := d.computerEntry(c, name)
	if err != nil {
		return err
	}
	if attrInt(e, "userAccountControl")&uacServerTrust != 0 || builtin(e) {
		return directory.ErrProtected
	}
	// A joined host may have child objects (BitLocker keys…): delete the tree.
	req := ldap.NewDelRequest(e.DN, []ldap.Control{ldap.NewControlString("1.2.840.113556.1.4.805", true, "")})
	return mapErr(c.Del(req))
}
