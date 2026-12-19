package scenroll

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"unicode/utf8"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/dpnac/libreds/internal/sshcli"
)

// FilePrompter asks the user while a certificate file is made.
type FilePrompter interface {
	// FilePassword asks for the password that protects the file, of
	// at least minLen characters (typed twice by the user).
	FilePassword(minLen int) (string, error)
	// Step tells what is being done.
	Step(msg string)
}

// FileOptions says where and how the certificate file is written.
type FileOptions struct {
	// Path is the .p12 file to write.
	Path string
	// Legacy encrypts it with 3DES and SHA-1, for systems that do not
	// read AES (Windows before 10 1709, old macOS).
	Legacy bool
	// Force replaces an existing file.
	Force bool
}

// FileModel is the model a certificate file is recorded with.
const FileModel = "Fichier .p12"

// Password lengths of a certificate file.
const (
	filePasswordMin = 12
	filePasswordMax = 128
)

// fileKeyBits is the size of a file's RSA key.
const fileKeyBits = 3072

// ErrFileExists is returned when the file is there and Force is not set.
var ErrFileExists = errors.New("le fichier existe déjà : choisissez un autre nom ou relancez avec --force")

// CheckFilePassword refuses passwords too short to protect a file that
// can be copied and attacked offline.
func CheckFilePassword(pw string) error {
	n := utf8.RuneCountInString(pw)
	if n < filePasswordMin || n > filePasswordMax {
		return fmt.Errorf("le mot de passe doit avoir de %d à %d caractères", filePasswordMin, filePasswordMax)
	}
	if !utf8.ValidString(pw) {
		return errors.New("mot de passe illisible")
	}
	for _, r := range pw {
		if r < 0x20 || r == 0x7f || r > 0xffff {
			return errors.New("le mot de passe contient un caractère non pris en charge")
		}
	}
	return nil
}

// FileSerial names a certificate file by its key, as the console records
// it.
func FileSerial(pub any) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("clé publique : %w", err)
	}
	h := sha256.Sum256(der)
	return "p12-" + hex.EncodeToString(h[:8]), nil
}

// EnrollFile makes a key on this computer, has its certificate issued
// with an enrollment code (a new file, or the renewal of an enrolled
// one) and writes both, with the authority, in a password-protected
// PKCS#12 file. Such a certificate opens no Windows or Linux session: it
// is for single sign-on, Wi-Fi / VPN and e-mail signing.
func EnrollFile(ctx context.Context, console Console, code string, opt FileOptions, p FilePrompter) (*Result, error) {
	path, err := filepath.Abs(opt.Path)
	if err != nil {
		return nil, fmt.Errorf("chemin du fichier : %w", err)
	}
	if !opt.Force {
		if _, err := os.Lstat(path); err == nil {
			return nil, ErrFileExists
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("fichier : %w", err)
		}
	}
	// The file is prepared first: a folder that cannot be written
	// stops here, before a certificate is issued.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".libreds-*.p12.tmp")
	if err != nil {
		return nil, fmt.Errorf("écrire dans le dossier du fichier : %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()

	// The password first: a typing mistake does not use the code.
	password, err := p.FilePassword(filePasswordMin)
	if err != nil {
		return nil, err
	}
	if err := CheckFilePassword(password); err != nil {
		return nil, err
	}
	p.Step("Génération de la clé sur cet ordinateur (quelques secondes)…")
	key, err := rsa.GenerateKey(rand.Reader, fileKeyBits)
	if err != nil {
		return nil, fmt.Errorf("générer la clé : %w", err)
	}
	serial, err := FileSerial(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	b, err := console.SmartcardBegin(ctx, code, sshcli.SmartcardInfo{Kind: "file", Serial: serial, Model: FileModel})
	if err != nil {
		return nil, err //nolint:wrapcheck // messages for the user.
	}
	if b.Renewal {
		p.Step(fmt.Sprintf("Renouvellement du fichier de certificat de %s.", b.Login))
	} else {
		p.Step(fmt.Sprintf("Fichier de certificat de %s.", b.Login))
	}
	cert, ca, err := issueCertificate(ctx, console, b, key, "générée")
	if err != nil {
		return nil, err
	}
	var chain []*x509.Certificate
	if ca != nil {
		chain = append(chain, ca)
	}
	enc := pkcs12.Modern2023
	if opt.Legacy {
		enc = pkcs12.LegacyDES
	}
	data, err := enc.Encode(key, cert, chain, password)
	if err != nil {
		return nil, fmt.Errorf("fichier PKCS#12 : %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return nil, fmt.Errorf("écrire le fichier : %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return nil, fmt.Errorf("écrire le fichier : %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("écrire le fichier : %w", err)
	}
	if !opt.Force {
		if _, err := os.Lstat(path); err == nil {
			return nil, ErrFileExists
		}
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return nil, fmt.Errorf("écrire le fichier : %w", err)
	}
	keep = true
	return &Result{Login: b.Login, Certificate: cert, Renewal: b.Renewal}, nil
}
