package linuxagent

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/dpnac/libreds/internal/agent"
	"github.com/dpnac/libreds/internal/agentproto"
)

// Smart card logon goes through SSSD: p11_child reads the card (PC/SC
// through pcscd, PKCS#11 through OpenSC), checks the certificate against
// the authority and its CRL, and the certificate's UPN names the account.
// p11_child reads both files at every logon: a new CRL needs no restart.
const (
	scCAFile  = "/etc/sssd/pki/libreds_smartcard_ca.pem"
	scCRLFile = "/etc/sssd/pki/libreds_smartcard_crl.pem"
	// pamSmartCard is the pam-auth-update profile (Debian, Ubuntu) that
	// asks for the PIN when a card is present.
	pamConfigs   = "/usr/share/pam-configs"
	pamSmartCard = "/usr/share/pam-configs/libreds-smartcard"
	// scIssuer matches the issuer of the logon certificates (sss-certmap
	// regular expression on the issuer's DN, most specific part first).
	scIssuer = "^CN=LibreDS Smart Card CA(,|$)"
	// scEKU are the usages a logon certificate holds: client
	// authentication and smart card logon, which certificate files
	// (.p12, secondary uses) do not have.
	scEKU = "clientAuth,1.3.6.1.4.1.311.20.2.2"
)

// pamSmartCardProfile tries the card before the passwords: without a card
// pam_sss gives up and the password modules follow.
const pamSmartCardProfile = `Name: Smart card logon (LibreDS)
Default: yes
Priority: 300
Auth-Type: Primary
Auth:
	[success=end default=ignore]	pam_sss.so try_cert_auth
Auth-Initial:
	[success=end default=ignore]	pam_sss.so try_cert_auth
`

// sssdSmartCard is the part of sssd.conf for smart card logon, after the
// domain section.
func sssdSmartCard(domain string) string {
	return "\n[pam]\npam_cert_auth = True\npam_cert_db_path = " + scCAFile + "\n" +
		"\n[certmap/" + domain + "/libreds]\n" +
		"matchrule = &&<ISSUER>" + scIssuer + "<EKU>" + scEKU + "\n" +
		"maprule = (|(userPrincipalName={subject_principal})(sAMAccountName={subject_principal.short_name}))\n"
}

// applySmartCardFiles writes the authority and its CRL (PEM) for
// p11_child, or removes them.
func (a *Linux) applySmartCardFiles(p *agentproto.SmartCardPolicy) error {
	if p == nil {
		for _, f := range []string{scCAFile, scCRLFile} {
			if err := os.Remove(a.path(f)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("retirer %s : %w", f, err)
			}
		}
		return nil
	}
	cas, err := agent.ParseTrustedCAs([]string{p.CA})
	if err != nil {
		return err //nolint:wrapcheck // explicit.
	}
	if _, err := x509.ParseRevocationList(p.CRL); err != nil {
		return fmt.Errorf("liste de révocation illisible : %w", err)
	}
	if _, err := a.put(scCAFile, cas[0].PEM(), 0o644); err != nil {
		return err
	}
	_, err = a.put(scCRLFile, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: p.CRL}), 0o644)
	return err
}

// applySmartCardPAM asks for the PIN at logon when a card is present:
// pam-auth-update profile, or authselect's with-smartcard feature. wasOn
// tells whether smart cards were on before this policy.
func (a *Linux) applySmartCardPAM(ctx context.Context, on, wasOn bool) error {
	if !on && !wasOn {
		return nil
	}
	if fi, err := os.Stat(a.path(pamConfigs)); err == nil && fi.IsDir() {
		if !on {
			if _, err := os.Stat(a.path(pamSmartCard)); errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if out, err := a.Run(ctx, "pam-auth-update", "--package", "--remove", "libreds-smartcard"); err != nil {
				return fmt.Errorf("pam-auth-update : %w %s", err, strings.TrimSpace(string(out)))
			}
			if err := os.Remove(a.path(pamSmartCard)); err != nil {
				return fmt.Errorf("retirer %s : %w", pamSmartCard, err)
			}
			a.Log.Info("ouverture de session par carte à puce retirée de PAM")
			return nil
		}
		changed, err := a.put(pamSmartCard, []byte(pamSmartCardProfile), 0o644)
		if err != nil || !changed {
			return err
		}
		if out, err := a.Run(ctx, "pam-auth-update", "--package", "--enable", "libreds-smartcard"); err != nil {
			return fmt.Errorf("pam-auth-update : %w %s", err, strings.TrimSpace(string(out)))
		}
		a.Log.Info("ouverture de session par carte à puce ajoutée à PAM")
		return nil
	}
	feature := "enable-feature"
	if !on {
		feature = "disable-feature"
	}
	if out, err := a.Run(ctx, "authselect", feature, "with-smartcard"); err != nil && on {
		return fmt.Errorf("authselect : %w %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
