package dirsvc

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// maxAliases bounds the secondary addresses of an object.
const maxAliases = 50

// validAddress reports whether a is a plain, lower-case mail address
// (local@domain, no display name, no quoting).
func validAddress(a string) bool {
	local, dom, ok := strings.Cut(a, "@")
	if !ok || len(a) > 254 || local == "" || len(local) > 64 || strings.HasPrefix(local, ".") ||
		strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return false
	}
	for _, r := range local {
		if !isAlnum(r) && !strings.ContainsRune(".!#$%&'*+/=?^_`{|}~-", r) {
			return false
		}
	}
	labels := strings.Split(dom, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
		for _, r := range l {
			if !isAlnum(r) && r != '-' {
				return false
			}
		}
	}
	return true
}

// isAlnum reports a lower-case ASCII letter or a digit.
func isAlnum(r rune) bool { return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' }

// cleanAliases puts aliases in lower case and drops blanks, duplicates
// and the primary address; invalid ones are reported as aliases.<i>, i
// being the index in the input. pos gives the input index of each kept
// alias.
func cleanAliases(in []string, mail string, fe FieldErrors) (out []string, pos []int) {
	out = []string{}
	for i, a := range in {
		a = strings.ToLower(strings.TrimSpace(a))
		switch {
		case a == "" || a == mail || slices.Contains(out, a):
		case !validAddress(a):
			fe["aliases."+strconv.Itoa(i)] = "invalid"
		default:
			out = append(out, a)
			pos = append(pos, i)
		}
	}
	if len(out) > maxAliases {
		fe["aliases"] = "too_many"
	}
	return out, pos
}

// addressChange is what an update does to an object's addresses.
type addressChange struct {
	self     string   // the object's GUID
	oldMail  string   // before the change
	oldAlias []string // before the change
	mail     *string  // new primary address; nil: unchanged
	aliases  *[]string
}

// check validates the change and refuses an address another object uses
// (mail, alias or UPN). It cleans c.aliases in place.
func (c addressChange) check(ctx context.Context, d Connector, fe FieldErrors) error {
	mail := c.oldMail
	if c.mail != nil {
		mail = *c.mail
	}
	aliases := c.oldAlias
	var pos []int
	if c.aliases != nil {
		*c.aliases, pos = cleanAliases(*c.aliases, mail, fe)
		aliases = *c.aliases
	}
	if mail == "" && len(aliases) > 0 {
		fe["aliases"] = "mail_required"
	}
	owned := append([]string{strings.ToLower(c.oldMail)}, c.oldAlias...)
	isNew := func(a string) bool { return a != "" && !slices.Contains(owned, a) }
	taken := func(a string) (bool, error) {
		owners, err := d.AddressOwners(ctx, a)
		if err != nil {
			return false, fmt.Errorf("check address: %w", err)
		}
		return slices.ContainsFunc(owners, func(o string) bool { return !strings.EqualFold(o, c.self) }), nil
	}
	if c.mail != nil && fe["mail"] == "" && isNew(mail) {
		t, err := taken(mail)
		if err != nil {
			return err
		}
		if t {
			fe["mail"] = "taken"
		}
	}
	if c.aliases != nil {
		for i, a := range aliases {
			if !isNew(a) {
				continue
			}
			t, err := taken(a)
			if err != nil {
				return err
			}
			if t {
				fe["aliases."+strconv.Itoa(pos[i])] = "taken"
			}
		}
	}
	return nil
}
