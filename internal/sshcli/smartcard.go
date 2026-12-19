package sshcli

import (
	"context"
	"errors"
)

// SmartcardInfo describes the card being enrolled.
type SmartcardInfo struct {
	Kind    string `json:"kind,omitempty"` // piv (default), token or file
	Serial  string `json:"serial"`
	Model   string `json:"model"`
	Version string `json:"version"`
	// Certificate is the LibreDS certificate already on a token (PEM).
	Certificate string `json:"certificate,omitempty"`
}

// SmartcardBegun is the console's answer to an enrollment code: the
// account and the PIV secrets to set on the card (never shown).
type SmartcardBegun struct {
	Secret        string `json:"secret"`
	Login         string `json:"login"`
	UPN           string `json:"upn"`
	DisplayName   string `json:"display_name"`
	Renewal       bool   `json:"renewal"`
	PUK           string `json:"puk"`
	ManagementKey string `json:"management_key"`
}

// SmartcardIssued is the logon certificate for the card.
type SmartcardIssued struct {
	Certificate string `json:"certificate"`
	CA          string `json:"ca"`
}

// smartcardErr turns console refusals into messages for the user.
func smartcardErr(err error) error {
	switch code(err) {
	case "invalid_code":
		return errors.New("code inconnu, expiré ou déjà utilisé : demandez-en un nouveau")
	case "smartcard_other_card":
		return errors.New("ce n'est pas la carte de ce code : branchez la carte à débloquer (ou choisissez-la avec --reader)")
	case "smartcard_token":
		return errors.New("LibreDS ne conserve pas le PUK d'un token : débloquez-le avec l'outil de son fabricant")
	case "smartcard_files":
		return errors.New("les fichiers de certificat (.p12) ne sont pas autorisés sur cette console")
	case "smartcard_self_unblock":
		return errors.New("le déblocage depuis Mon espace est désactivé : demandez un code à un administrateur")
	case "smartcards_disabled":
		return errors.New("les cartes à puce ne sont pas activées sur cette console")
	case "smartcard_in_use":
		return errors.New("cette carte est déjà enregistrée (ou ce n'est pas la carte à renouveler) : révoquez-la d'abord dans la console")
	case "smartcard_account":
		return errors.New("ce compte ne peut pas recevoir de carte (désactivé, intégré ou sans UPN)")
	case "smartcard_state":
		return errors.New("la carte à renouveler n'est plus active")
	case "validation_failed":
		return errors.New("demande refusée par la console (carte ou clé non conforme)")
	}
	return err
}

// SmartcardBegin starts an enrollment with its code.
func (c *Client) SmartcardBegin(ctx context.Context, enrollCode string, info SmartcardInfo) (SmartcardBegun, error) {
	in := struct {
		Code string `json:"code"`
		SmartcardInfo
	}{enrollCode, info}
	var out SmartcardBegun
	if err := c.call(ctx, "POST", "/smartcards/enroll/begin", in, &out); err != nil {
		return out, smartcardErr(err)
	}
	return out, nil
}

// SmartcardIssue sends the request signed by the card's key and returns
// its certificate.
func (c *Client) SmartcardIssue(ctx context.Context, secret, csrPEM string) (SmartcardIssued, error) {
	in := map[string]string{"secret": secret, "csr": csrPEM}
	var out SmartcardIssued
	if err := c.call(ctx, "POST", "/smartcards/enroll/issue", in, &out); err != nil {
		return out, smartcardErr(err)
	}
	return out, nil
}

// SmartcardUnblock is the console's answer to an unblock code: the PUK it
// keeps for the card and the one to set (never shown).
type SmartcardUnblock struct {
	Secret      string `json:"secret"`
	Login       string `json:"login"`
	UPN         string `json:"upn"`
	DisplayName string `json:"display_name"`
	PUK         string `json:"puk"`
	NewPUK      string `json:"new_puk"`
}

// SmartcardUnblockBegin starts a PIN unblock with its code.
func (c *Client) SmartcardUnblockBegin(ctx context.Context, unblockCode, serial string) (SmartcardUnblock, error) {
	in := map[string]string{"code": unblockCode, "serial": serial}
	var out SmartcardUnblock
	if err := c.call(ctx, "POST", "/smartcards/unblock/begin", in, &out); err != nil {
		return out, smartcardErr(err)
	}
	return out, nil
}

// SmartcardUnblockFinish tells the console the PIN was reset and the new
// PUK set.
func (c *Client) SmartcardUnblockFinish(ctx context.Context, secret string) error {
	if err := c.call(ctx, "POST", "/smartcards/unblock/finish", map[string]string{"secret": secret}, nil); err != nil {
		return smartcardErr(err)
	}
	return nil
}
