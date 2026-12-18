//go:build windows

package winagent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// systemHost calls Windows.
type systemHost struct{}

var (
	netapi32                    = windows.NewLazySystemDLL("netapi32.dll")
	procNetJoinDomain           = netapi32.NewProc("NetJoinDomain")
	procNetLocalGroupAddMembers = netapi32.NewProc("NetLocalGroupAddMembers")
	procNetLocalGroupDelMembers = netapi32.NewProc("NetLocalGroupDelMembers")
	procNetUserEnum             = netapi32.NewProc("NetUserEnum")
	procNetUserSetInfo          = netapi32.NewProc("NetUserSetInfo")
)

// NetJoinDomain flags (lmjoin.h).
const (
	netsetupJoinDomain       = 0x00000001
	netsetupJoinUnsecure     = 0x00000040
	netsetupMachinePwdPassed = 0x00000080
)

// Error codes of the local group functions (winerror.h).
const (
	errorMemberNotInAlias = 1377
	errorMemberInAlias    = 1378
)

// joinErrors explain the usual failures of NetJoinDomain.
var joinErrors = map[syscall.Errno]string{
	5:    "accès refusé",
	53:   "contrôleur injoignable (réseau, pare-feu)",
	1326: "mot de passe à usage unique refusé (compte d'ordinateur recréé ou déjà utilisé ?)",
	1355: "domaine introuvable : le DNS de l'ordinateur ne résout pas le domaine",
	1398: "écart d'horloge trop grand avec le contrôleur",
	2691: "l'ordinateur est déjà joint à un domaine",
}

func (systemHost) ComputerName() (string, error) {
	n, err := windows.ComputerName()
	if err != nil {
		return "", fmt.Errorf("GetComputerName: %w", err)
	}
	return n, nil
}

func (systemHost) OSInfo() OSInfo {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return OSInfo{Product: "Windows"}
	}
	defer k.Close()
	str := func(n string) string { v, _, _ := k.GetStringValue(n); return v }
	o := OSInfo{Product: str("ProductName"), Release: str("DisplayVersion")}
	build := str("CurrentBuildNumber")
	major, _, _ := k.GetIntegerValue("CurrentMajorVersionNumber")
	minor, _, _ := k.GetIntegerValue("CurrentMinorVersionNumber")
	o.Version = fmt.Sprintf("%d.%d.%s", major, minor, build)
	o.Build = build
	if ubr, _, err := k.GetIntegerValue("UBR"); err == nil {
		o.Build = fmt.Sprintf("%s.%d", build, ubr)
	}
	// Windows 11 still says "Windows 10" in ProductName.
	if n := atoi(build); n >= 22000 && strings.HasPrefix(o.Product, "Windows 10") {
		o.Product = "Windows 11" + strings.TrimPrefix(o.Product, "Windows 10")
	}
	if o.Release == "" {
		o.Release = str("ReleaseId")
	}
	return o
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func (systemHost) BootTime() time.Time { return time.Now().Add(-windows.DurationSinceBoot()) }

func (systemHost) Join(domain, password string) error {
	d, err := windows.UTF16PtrFromString(domain)
	if err != nil {
		return fmt.Errorf("domain: %w", err)
	}
	p, err := windows.UTF16PtrFromString(password)
	if err != nil {
		return errors.New("invalid one-time password")
	}
	r, _, _ := procNetJoinDomain.Call(0, uintptr(unsafe.Pointer(d)), 0, 0, uintptr(unsafe.Pointer(p)), //nolint:gosec // G103: Win32 call.
		netsetupJoinDomain|netsetupJoinUnsecure|netsetupMachinePwdPassed)
	if r == 0 {
		return nil
	}
	code := syscall.Errno(r)
	if msg, ok := joinErrors[code]; ok {
		return fmt.Errorf("%s (erreur %d)", msg, r)
	}
	return fmt.Errorf("NetJoinDomain : %w (erreur %d)", code, r)
}

func (systemHost) LookupSID(account string) (string, error) {
	sid, _, _, err := windows.LookupSID("", account)
	if err != nil {
		return "", fmt.Errorf("LookupAccountName: %w", err)
	}
	return sid.String(), nil
}

// groupName is the local (translated) name of a builtin group.
func groupName(sid string) (*uint16, error) {
	s, err := windows.StringToSid(sid)
	if err != nil {
		return nil, fmt.Errorf("SID %s: %w", sid, err)
	}
	name, _, _, err := s.LookupAccount("")
	if err != nil {
		return nil, fmt.Errorf("group %s: %w", sid, err)
	}
	return windows.UTF16PtrFromString(name) //nolint:wrapcheck // plain conversion.
}

// localGroupMembers calls NetLocalGroupAddMembers or DelMembers with one
// LOCALGROUP_MEMBERS_INFO_0 (a SID).
func localGroupMembers(proc *windows.LazyProc, group, member string) (syscall.Errno, error) {
	g, err := groupName(group)
	if err != nil {
		return 0, err
	}
	m, err := windows.StringToSid(member)
	if err != nil {
		return 0, fmt.Errorf("SID %s: %w", member, err)
	}
	info := struct{ sid *windows.SID }{m}
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(g)), 0, uintptr(unsafe.Pointer(&info)), 1) //nolint:gosec // G103: Win32 call.
	return syscall.Errno(r), nil
}

func (systemHost) AddMember(group, member string) (bool, error) {
	code, err := localGroupMembers(procNetLocalGroupAddMembers, group, member)
	switch {
	case err != nil:
		return false, err
	case code == 0:
		return true, nil
	case code == errorMemberInAlias:
		return false, nil
	}
	return false, fmt.Errorf("NetLocalGroupAddMembers: %w", code)
}

func (systemHost) RemoveMember(group, member string) error {
	code, err := localGroupMembers(procNetLocalGroupDelMembers, group, member)
	switch {
	case err != nil:
		return err
	case code == 0, code == errorMemberNotInAlias:
		return nil
	}
	return fmt.Errorf("NetLocalGroupDelMembers: %w", code)
}

// openStore opens one of the computer's certificate stores: Root in the
// local machine location, NTAuth in the enterprise one (where Windows
// also copies the directory's NTAuthCertificates).
func openStore(s CertStore) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(string(s))
	if err != nil {
		return 0, err //nolint:wrapcheck // constant.
	}
	location := uint32(windows.CERT_SYSTEM_STORE_LOCAL_MACHINE)
	if s == StoreNTAuth {
		location = windows.CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE
	}
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0,
		location, uintptr(unsafe.Pointer(name))) //nolint:gosec // G103: Windows API.
	if err != nil {
		return 0, fmt.Errorf("magasin %s de l'ordinateur : %w", s, err)
	}
	return store, nil
}

func (systemHost) AddCertificate(s CertStore, der []byte) (bool, error) {
	if len(der) == 0 {
		return false, errors.New("certificat vide")
	}
	store, err := openStore(s)
	if err != nil {
		return false, err
	}
	defer windows.CertCloseStore(store, 0)                                                                                             //nolint:errcheck // read handle.
	ctx, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING, &der[0], uint32(len(der))) //nolint:gosec // G115: certificate size.
	if err != nil {
		return false, fmt.Errorf("certificat : %w", err)
	}
	defer windows.CertFreeCertificateContext(ctx) //nolint:errcheck // always succeeds.
	err = windows.CertAddCertificateContextToStore(store, ctx, windows.CERT_STORE_ADD_NEW, nil)
	var en windows.Errno
	if errors.As(err, &en) && en == windows.Errno(windows.CRYPT_E_EXISTS) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("ajout au magasin %s : %w", s, err)
	}
	return true, nil
}

func (systemHost) RemoveCertificate(s CertStore, sum string) error {
	store, err := openStore(s)
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0) //nolint:errcheck // read handle.
	var prev *windows.CertContext
	for {
		c, err := windows.CertEnumCertificatesInStore(store, prev)
		if err != nil || c == nil {
			return nil // end of the store: not there
		}
		got := sha256.Sum256(unsafe.Slice(c.EncodedCert, c.Length)) //nolint:gosec // G103: Windows API.
		if hex.EncodeToString(got[:]) == sum {
			dup := windows.CertDuplicateCertificateContext(c)
			_ = windows.CertFreeCertificateContext(c)
			if err := windows.CertDeleteCertificateFromStore(dup); err != nil {
				return fmt.Errorf("retrait du magasin %s : %w", s, err)
			}
			return nil
		}
		prev = c
	}
}

func (systemHost) PolicyString(key, name string) (string, bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("open %s: %w", key, err)
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read %s\\%s: %w", key, name, err)
	}
	return v, true, nil
}

func (systemHost) SetPolicyString(key, name, value string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, key, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("create %s: %w", key, err)
	}
	defer k.Close()
	if err := k.SetStringValue(name, value); err != nil {
		return fmt.Errorf("write %s\\%s: %w", key, name, err)
	}
	return nil
}

func (systemHost) DeletePolicyValue(key, name string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open %s: %w", key, err)
	}
	defer k.Close()
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("delete %s\\%s: %w", key, name, err)
	}
	return nil
}

// Local accounts (lmaccess.h).
const (
	filterNormalAccount   = 0x0002
	maxPreferredLength    = 0xFFFFFFFF
	errorMoreData         = 234
	ufScript              = 0x0001
	ufAccountDisable      = 0x0002
	ufLockout             = 0x0010
	nerrPasswordTooShort  = 2245
	domainUserRIDAdmin    = 500
	userInfoLevelPassword = 1003
	userInfoLevelFlags    = 1008
)

// userInfo20 is USER_INFO_20.
type userInfo20 struct {
	name, fullName, comment *uint16
	flags, userID           uint32
}

// builtinAdmin finds the account whose RID is 500 (renamed or translated:
// Administrateur, Administrator…) and returns its name and flags.
func builtinAdmin() (string, uint32, error) {
	var resume uint32
	for {
		var buf *byte
		var read, total uint32
		r, _, _ := procNetUserEnum.Call(0, 20, filterNormalAccount, uintptr(unsafe.Pointer(&buf)), maxPreferredLength, //nolint:gosec // G103: Win32 call.
			uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume))) //nolint:gosec // G103: Win32 call.
		if r != 0 && r != errorMoreData {
			return "", 0, fmt.Errorf("NetUserEnum: %w", syscall.Errno(r))
		}
		if buf != nil {
			users := unsafe.Slice((*userInfo20)(unsafe.Pointer(buf)), read) //nolint:gosec // G103: Win32 buffer.
			for _, u := range users {
				if u.userID == domainUserRIDAdmin {
					name := windows.UTF16PtrToString(u.name)
					flags := u.flags
					_ = windows.NetApiBufferFree(buf)
					return name, flags, nil
				}
			}
			_ = windows.NetApiBufferFree(buf)
		}
		if r != errorMoreData {
			return "", 0, errors.New("compte Administrateur intégré (RID 500) introuvable")
		}
	}
}

func netUserSetInfo(name *uint16, level uint32, info unsafe.Pointer) error {
	var parm uint32
	r, _, _ := procNetUserSetInfo.Call(0, uintptr(unsafe.Pointer(name)), uintptr(level), uintptr(info), uintptr(unsafe.Pointer(&parm))) //nolint:gosec // G103: Win32 call.
	switch r {
	case 0:
		return nil
	case nerrPasswordTooShort:
		return errors.New("mot de passe refusé par la stratégie de mot de passe de l'ordinateur (longueur, complexité, historique)") //nolint:misspell // French.
	}
	return fmt.Errorf("NetUserSetInfo (niveau %d) : %w", level, syscall.Errno(r))
}

func (systemHost) SetBuiltinAdminPassword(password string) (string, error) {
	name, flags, err := builtinAdmin()
	if err != nil {
		return "", err
	}
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return "", fmt.Errorf("account name: %w", err)
	}
	pw, err := windows.UTF16FromString(password)
	if err != nil {
		return "", errors.New("mot de passe invalide")
	}
	defer clear(pw)
	info := struct{ password *uint16 }{&pw[0]}
	if err := netUserSetInfo(n, userInfoLevelPassword, unsafe.Pointer(&info)); err != nil { //nolint:gosec // G103: Win32 struct.
		return "", err
	}
	// Enabled and unlocked: the account is there for when the domain is
	// out of reach.
	if want := (flags | ufScript) &^ (ufAccountDisable | ufLockout); want != flags {
		f := struct{ flags uint32 }{want}
		if err := netUserSetInfo(n, userInfoLevelFlags, unsafe.Pointer(&f)); err != nil { //nolint:gosec // G103: Win32 struct.
			return "", fmt.Errorf("activation du compte : %w", err)
		}
	}
	return name, nil
}
