package samba

import (
	"context"
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/dpnac/libreds/internal/directory"
)

// allUserAttrs asks for every stored attribute and the computed ones the
// console shows.
var allUserAttrs = []string{
	"*", "msDS-User-Account-Control-Computed", "msDS-UserPasswordExpiryTimeComputed", "msDS-ResultantPSO",
}

// secretAttrs are never returned, even if the directory sends them: Samba
// keeps them from LDAP clients, this is a second guard.
var secretAttrs = map[string]bool{
	"unicodepwd": true, "dbcspwd": true, "ntpwdhistory": true, "lmpwdhistory": true,
	"supplementalcredentials": true, "currentvalue": true, "priorvalue": true,
	"trustauthincoming": true, "trustauthoutgoing": true, "initialauthincoming": true,
	"initialauthoutgoing": true, "userpassword": true, "unixuserpassword": true,
	"mssfu30password": true, "ms-mcs-admpwd": true, "mslaps-password": true,
	"mslaps-encryptedpassword": true, "mslaps-encryptedpasswordhistory": true,
	"mslaps-encrypteddsrmpassword": true, "mslaps-encrypteddsrmpasswordhistory": true,
	"msds-executescriptpassword": true, "msfve-recoverypassword": true,
}

// fileTimeAttrs hold Windows FILETIME integers.
var fileTimeAttrs = map[string]bool{
	"pwdlastset": true, "lastlogon": true, "lastlogontimestamp": true, "lastlogoff": true,
	"badpasswordtime": true, "accountexpires": true, "lockouttime": true,
	"msds-userpasswordexpirytimecomputed": true, "msds-lastsuccessfulinteractivelogontime": true,
	"msds-lastfailedinteractivelogontime": true,
}

// generalizedTimeAttrs hold LDAP GeneralizedTime values.
var generalizedTimeAttrs = map[string]bool{
	"whencreated": true, "whenchanged": true, "dscorepropagationdata": true,
}

// binaryAttrs are always shown as bytes, whatever their content.
var binaryAttrs = map[string]bool{
	"ntsecuritydescriptor": true, "usercertificate": true, "usersmimecertificate": true,
	"thumbnailphoto": true, "jpegphoto": true, "msds-keycredentiallink": true,
	"replpropertymetadata": true, "msds-generationid": true, "logonhours": true,
	"usercert": true, "cacertificate": true, "msexchmailboxguid": true,
}

var uacNames = []struct {
	bit  int64
	name string
}{
	{0x0001, "SCRIPT"}, {0x0002, "ACCOUNTDISABLE"}, {0x0008, "HOMEDIR_REQUIRED"},
	{0x0010, "LOCKOUT"}, {0x0020, "PASSWD_NOTREQD"}, {0x0040, "PASSWD_CANT_CHANGE"},
	{0x0080, "ENCRYPTED_TEXT_PWD_ALLOWED"}, {0x0100, "TEMP_DUPLICATE_ACCOUNT"},
	{0x0200, "NORMAL_ACCOUNT"}, {0x0800, "INTERDOMAIN_TRUST_ACCOUNT"},
	{0x1000, "WORKSTATION_TRUST_ACCOUNT"}, {0x2000, "SERVER_TRUST_ACCOUNT"},
	{0x10000, "DONT_EXPIRE_PASSWORD"}, {0x20000, "MNS_LOGON_ACCOUNT"},
	{0x40000, "SMARTCARD_REQUIRED"}, {0x80000, "TRUSTED_FOR_DELEGATION"},
	{0x100000, "NOT_DELEGATED"}, {0x200000, "USE_DES_KEY_ONLY"},
	{0x400000, "DONT_REQ_PREAUTH"}, {0x800000, "PASSWORD_EXPIRED"},
	{0x1000000, "TRUSTED_TO_AUTH_FOR_DELEGATION"}, {0x4000000, "PARTIAL_SECRETS_ACCOUNT"},
}

// UserAttributes returns every attribute of a user, sorted by name, with
// readable forms of identifiers, dates and flags. Secrets are left out.
func (d *Directory) UserAttributes(ctx context.Context, id string) ([]directory.Attribute, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	raw, err := guidBytes(id)
	if err != nil {
		return nil, directory.ErrNotFound
	}
	es, err := search(c, d.base, ldap.ScopeWholeSubtree,
		"(&"+userFilter+"(objectGUID="+ldapBinary(raw)+"))", allUserAttrs)
	if err != nil {
		return nil, err
	}
	if len(es) != 1 {
		return nil, directory.ErrNotFound
	}
	return entryAttributes(es[0]), nil
}

// entryAttributes converts an entry's attributes for display.
func entryAttributes(e *ldap.Entry) []directory.Attribute {
	out := make([]directory.Attribute, 0, len(e.Attributes))
	for _, a := range e.Attributes {
		key := strings.ToLower(a.Name)
		if secretAttrs[key] || len(a.ByteValues) == 0 {
			continue
		}
		out = append(out, convertAttribute(a.Name, key, a.ByteValues))
	}
	slices.SortFunc(out, func(a, b directory.Attribute) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out
}

func convertAttribute(name, key string, vals [][]byte) directory.Attribute {
	a := directory.Attribute{Name: name, Kind: "text", Values: make([]string, len(vals))}
	decode := func(kind string, f func(v []byte) string) {
		a.Kind = kind
		a.Decoded = make([]string, len(vals))
		for i, v := range vals {
			a.Decoded[i] = f(v)
		}
	}
	switch {
	case key == "objectguid":
		decode("guid", guidString)
	case key == "objectsid" || key == "sidhistory":
		decode("sid", sidString)
	case fileTimeAttrs[key]:
		decode("time", func(v []byte) string { return rfc3339(fileTime(string(v))) })
	case generalizedTimeAttrs[key]:
		decode("time", func(v []byte) string {
			t := generalizedTime(string(v))
			if t.IsZero() {
				return ""
			}
			return t.UTC().Format(time.RFC3339)
		})
	case key == "useraccountcontrol" || key == "msds-user-account-control-computed":
		decode("flags", func(v []byte) string { return uacFlags(string(v)) })
	}
	binary := binaryAttrs[key] || a.Kind == "guid" || a.Kind == "sid"
	for _, v := range vals {
		if !binary && !printable(v) {
			binary = true
		}
	}
	if binary && a.Kind == "text" {
		decode("binary", func(v []byte) string { return strconv.Itoa(len(v)) })
	}
	for i, v := range vals {
		if binary {
			a.Values[i] = base64.StdEncoding.EncodeToString(v)
		} else {
			a.Values[i] = string(v)
		}
	}
	return a
}

func rfc3339(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format(time.RFC3339)
}

// printable reports whether v is UTF-8 text without control characters
// other than tabs and line breaks.
func printable(v []byte) bool {
	if !utf8.Valid(v) {
		return false
	}
	for _, r := range string(v) {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' || r == 0x7f {
			return false
		}
	}
	return true
}

// uacFlags names the bits of a userAccountControl value.
func uacFlags(s string) string {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return ""
	}
	var names []string
	for _, f := range uacNames {
		if n&f.bit != 0 {
			names = append(names, f.name)
			n &^= f.bit
		}
	}
	if n != 0 {
		names = append(names, "0x"+strconv.FormatInt(n, 16))
	}
	return strings.Join(names, ", ")
}
