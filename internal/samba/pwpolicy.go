package samba

import (
	"context"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/dpnac/libreds/internal/directory"
)

// Password policies: the domain's (attributes of the domain object) and
// the fine-grained ones (msDS-PasswordSettings objects, PSO).

const (
	// pwdComplex is DOMAIN_PASSWORD_COMPLEX in pwdProperties.
	pwdComplex = 1
	// ticksPerMinute: AD durations are 100 ns intervals, stored negative.
	ticksPerMinute = int64(60 * 10_000_000)
	ticksPerDay    = 24 * 60 * ticksPerMinute
	// never is the duration meaning never / until an administrator unlocks.
	never = math.MinInt64
)

var domainPolicyAttrs = []string{
	"minPwdLength", "pwdProperties", "pwdHistoryLength", "maxPwdAge", "minPwdAge",
	"lockoutThreshold", "lockoutDuration", "lockOutObservationWindow",
}

var psoAttrs = []string{
	"objectGUID", "cn", "msDS-PasswordSettingsPrecedence", "msDS-PSOAppliesTo",
	"msDS-MinimumPasswordLength", "msDS-PasswordComplexityEnabled", "msDS-PasswordHistoryLength",
	"msDS-MaximumPasswordAge", "msDS-MinimumPasswordAge",
	"msDS-LockoutThreshold", "msDS-LockoutDuration", "msDS-LockoutObservationWindow",
}

// fromTicks converts a stored duration to whole units (0 for never).
func fromTicks(s string, unit int64) int {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n == never || n == 0 {
		return 0
	}
	if n < 0 {
		n = -n
	}
	return int((n + unit/2) / unit)
}

// toTicks is the stored form of a duration in units (0: never).
func toTicks(v int, unit int64) string {
	if v <= 0 {
		return strconv.FormatInt(never, 10)
	}
	return strconv.FormatInt(-int64(v)*unit, 10)
}

// toTicksZero is toTicks where 0 is stored as 0 (minimum age: none).
func toTicksZero(v int, unit int64) string {
	if v <= 0 {
		return "0"
	}
	return strconv.FormatInt(-int64(v)*unit, 10)
}

// DomainPasswordPolicy implements directory.PasswordPolicyProvider.
func (d *Directory) DomainPasswordPolicy(ctx context.Context) (directory.PasswordPolicy, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return directory.PasswordPolicy{}, err
	}
	defer c.Close()
	es, err := search(c, d.base, ldap.ScopeBaseObject, "(objectClass=*)", domainPolicyAttrs)
	if err != nil {
		return directory.PasswordPolicy{}, err
	}
	if len(es) != 1 {
		return directory.PasswordPolicy{}, directory.ErrNotFound
	}
	e := es[0]
	return directory.PasswordPolicy{
		MinLength:          int(attrInt(e, "minPwdLength")),
		Complexity:         attrInt(e, "pwdProperties")&pwdComplex != 0,
		History:            int(attrInt(e, "pwdHistoryLength")),
		MaxAgeDays:         fromTicks(attr(e, "maxPwdAge"), ticksPerDay),
		MinAgeDays:         fromTicks(attr(e, "minPwdAge"), ticksPerDay),
		LockoutThreshold:   int(attrInt(e, "lockoutThreshold")),
		LockoutMinutes:     fromTicks(attr(e, "lockoutDuration"), ticksPerMinute),
		ObservationMinutes: fromTicks(attr(e, "lockOutObservationWindow"), ticksPerMinute),
	}, nil
}

// SetDomainPasswordPolicy implements directory.PasswordPolicyProvider.
func (d *Directory) SetDomainPasswordPolicy(ctx context.Context, p directory.PasswordPolicy) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	es, err := search(c, d.base, ldap.ScopeBaseObject, "(objectClass=*)", []string{"pwdProperties"})
	if err != nil {
		return err
	}
	if len(es) != 1 {
		return directory.ErrNotFound
	}
	props := attrInt(es[0], "pwdProperties") &^ pwdComplex
	if p.Complexity {
		props |= pwdComplex
	}
	m := ldap.NewModifyRequest(d.base, nil)
	m.Replace("minPwdLength", []string{strconv.Itoa(p.MinLength)})
	m.Replace("pwdProperties", []string{strconv.FormatInt(props, 10)})
	m.Replace("pwdHistoryLength", []string{strconv.Itoa(p.History)})
	m.Replace("maxPwdAge", []string{toTicks(p.MaxAgeDays, ticksPerDay)})
	m.Replace("minPwdAge", []string{toTicksZero(p.MinAgeDays, ticksPerDay)})
	m.Replace("lockoutThreshold", []string{strconv.Itoa(p.LockoutThreshold)})
	m.Replace("lockoutDuration", []string{toTicks(p.LockoutMinutes, ticksPerMinute)})
	m.Replace("lockOutObservationWindow", []string{toTicksZero(p.ObservationMinutes, ticksPerMinute)})
	return mapErr(c.Modify(m))
}

func (d *Directory) psoContainer() string {
	return "CN=Password Settings Container,CN=System," + d.base
}

func toPSO(e *ldap.Entry) directory.PasswordPolicy {
	applies := e.GetAttributeValues("msDS-PSOAppliesTo")
	slices.SortFunc(applies, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	if applies == nil {
		applies = []string{}
	}
	return directory.PasswordPolicy{
		ID:                 guidString(e.GetRawAttributeValue("objectGUID")),
		Name:               attr(e, "cn"),
		Precedence:         int(attrInt(e, "msDS-PasswordSettingsPrecedence")),
		AppliesTo:          applies,
		MinLength:          int(attrInt(e, "msDS-MinimumPasswordLength")),
		Complexity:         strings.EqualFold(attr(e, "msDS-PasswordComplexityEnabled"), "TRUE"),
		History:            int(attrInt(e, "msDS-PasswordHistoryLength")),
		MaxAgeDays:         fromTicks(attr(e, "msDS-MaximumPasswordAge"), ticksPerDay),
		MinAgeDays:         fromTicks(attr(e, "msDS-MinimumPasswordAge"), ticksPerDay),
		LockoutThreshold:   int(attrInt(e, "msDS-LockoutThreshold")),
		LockoutMinutes:     fromTicks(attr(e, "msDS-LockoutDuration"), ticksPerMinute),
		ObservationMinutes: fromTicks(attr(e, "msDS-LockoutObservationWindow"), ticksPerMinute),
	}
}

// psoValues are the attributes written for a fine-grained policy.
func psoValues(p directory.PasswordPolicy) [][2]string {
	complexity := "FALSE"
	if p.Complexity {
		complexity = "TRUE"
	}
	return [][2]string{
		{"msDS-PasswordSettingsPrecedence", strconv.Itoa(p.Precedence)},
		{"msDS-PasswordReversibleEncryptionEnabled", "FALSE"},
		{"msDS-MinimumPasswordLength", strconv.Itoa(p.MinLength)},
		{"msDS-PasswordComplexityEnabled", complexity},
		{"msDS-PasswordHistoryLength", strconv.Itoa(p.History)},
		{"msDS-MaximumPasswordAge", toTicks(p.MaxAgeDays, ticksPerDay)},
		{"msDS-MinimumPasswordAge", toTicksZero(p.MinAgeDays, ticksPerDay)},
		{"msDS-LockoutThreshold", strconv.Itoa(p.LockoutThreshold)},
		{"msDS-LockoutDuration", toTicks(p.LockoutMinutes, ticksPerMinute)},
		{"msDS-LockoutObservationWindow", toTicksZero(p.ObservationMinutes, ticksPerMinute)},
	}
}

func (d *Directory) psoEntry(c *ldap.Conn, id string) (*ldap.Entry, error) {
	raw, err := guidBytes(id)
	if err != nil {
		return nil, directory.ErrNotFound
	}
	es, err := search(c, d.psoContainer(), ldap.ScopeSingleLevel,
		"(&(objectClass=msDS-PasswordSettings)(objectGUID="+ldapBinary(raw)+"))", psoAttrs)
	if err != nil {
		return nil, err
	}
	if len(es) != 1 {
		return nil, directory.ErrNotFound
	}
	return es[0], nil
}

// FineGrainedPolicies implements directory.PasswordPolicyProvider, by
// precedence.
func (d *Directory) FineGrainedPolicies(ctx context.Context) ([]directory.PasswordPolicy, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	es, err := search(c, d.psoContainer(), ldap.ScopeSingleLevel, "(objectClass=msDS-PasswordSettings)", psoAttrs)
	if err != nil {
		if strings.Contains(err.Error(), "No Such Object") {
			return []directory.PasswordPolicy{}, nil
		}
		return nil, err
	}
	out := make([]directory.PasswordPolicy, 0, len(es))
	for _, e := range es {
		out = append(out, toPSO(e))
	}
	slices.SortFunc(out, func(a, b directory.PasswordPolicy) int {
		if a.Precedence != b.Precedence {
			return a.Precedence - b.Precedence
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out, nil
}

// FineGrainedPolicy implements directory.PasswordPolicyProvider.
func (d *Directory) FineGrainedPolicy(ctx context.Context, id string) (directory.PasswordPolicy, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return directory.PasswordPolicy{}, err
	}
	defer c.Close()
	e, err := d.psoEntry(c, id)
	if err != nil {
		return directory.PasswordPolicy{}, err
	}
	return toPSO(e), nil
}

// CreateFineGrainedPolicy implements directory.PasswordPolicyProvider.
func (d *Directory) CreateFineGrainedPolicy(ctx context.Context, p directory.PasswordPolicy) (directory.PasswordPolicy, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return directory.PasswordPolicy{}, err
	}
	defer c.Close()
	dn := "CN=" + ldap.EscapeDN(p.Name) + "," + d.psoContainer()
	a := ldap.NewAddRequest(dn, nil)
	a.Attribute("objectClass", []string{"msDS-PasswordSettings"})
	for _, kv := range psoValues(p) {
		a.Attribute(kv[0], []string{kv[1]})
	}
	if len(p.AppliesTo) > 0 {
		a.Attribute("msDS-PSOAppliesTo", p.AppliesTo)
	}
	if err := c.Add(a); err != nil {
		return directory.PasswordPolicy{}, mapErr(err)
	}
	es, err := search(c, dn, ldap.ScopeBaseObject, "(objectClass=*)", psoAttrs)
	if err != nil {
		return directory.PasswordPolicy{}, err
	}
	if len(es) != 1 {
		return directory.PasswordPolicy{}, directory.ErrNotFound
	}
	return toPSO(es[0]), nil
}

// UpdateFineGrainedPolicy implements directory.PasswordPolicyProvider; the
// name is not changed.
func (d *Directory) UpdateFineGrainedPolicy(ctx context.Context, id string, p directory.PasswordPolicy) (directory.PasswordPolicy, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return directory.PasswordPolicy{}, err
	}
	defer c.Close()
	e, err := d.psoEntry(c, id)
	if err != nil {
		return directory.PasswordPolicy{}, err
	}
	m := ldap.NewModifyRequest(e.DN, nil)
	for _, kv := range psoValues(p) {
		m.Replace(kv[0], []string{kv[1]})
	}
	if len(p.AppliesTo) > 0 {
		m.Replace("msDS-PSOAppliesTo", p.AppliesTo)
	} else if len(e.GetAttributeValues("msDS-PSOAppliesTo")) > 0 {
		m.Delete("msDS-PSOAppliesTo", nil)
	}
	if err := c.Modify(m); err != nil {
		return directory.PasswordPolicy{}, mapErr(err)
	}
	e, err = d.psoEntry(c, id)
	if err != nil {
		return directory.PasswordPolicy{}, err
	}
	return toPSO(e), nil
}

// DeleteFineGrainedPolicy implements directory.PasswordPolicyProvider.
func (d *Directory) DeleteFineGrainedPolicy(ctx context.Context, id string) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	e, err := d.psoEntry(c, id)
	if err != nil {
		return err
	}
	return mapErr(c.Del(ldap.NewDelRequest(e.DN, nil)))
}
