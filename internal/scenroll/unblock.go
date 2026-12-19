package scenroll

import (
	"context"
	"errors"
	"fmt"

	"github.com/dpnac/libreds/internal/piv"
	"github.com/dpnac/libreds/internal/sshcli"
)

// UnblockConsole is the part of the console client a PIN unblock needs.
type UnblockConsole interface {
	SmartcardUnblockBegin(ctx context.Context, code, serial string) (sshcli.SmartcardUnblock, error)
	SmartcardUnblockFinish(ctx context.Context, secret string) error
}

// UnblockResult is the unblocked card.
type UnblockResult struct {
	Login string
	// Confirmed: the console recorded the new PUK. When it did not, the
	// card works all the same; the next unblock tries both PUKs.
	Confirmed bool
	// ConfirmError is why the console did not record it.
	ConfirmError error
}

// ErrPUKBlocked is returned when the card's PUK is blocked: only a reset
// of the card and a new enrollment are left.
var ErrPUKBlocked = errors.New("le PUK de la carte est bloqué : elle doit être réinitialisée (« ykman piv reset » pour une YubiKey), " +
	"puis enrôlée à nouveau avec un code d'enrôlement")

// Unblock sets a new PIN on a PIV card with an unblock code: the PIN is
// chosen here and never leaves the computer; the PUK comes from the console
// (sealed there, never shown) and is replaced afterwards.
func Unblock(ctx context.Context, console UnblockConsole, card *piv.Card, code string, p Prompter) (*UnblockResult, error) {
	serial, err := card.Identifier()
	if err != nil {
		return nil, fmt.Errorf("lire l'identifiant de la carte : %w", err)
	}
	if serial == "" {
		return nil, errors.New("cette carte n'a pas d'identifiant : ce n'est pas une carte enrôlée par LibreDS")
	}
	p.Step(fmt.Sprintf("Carte %s n° %s.", card.Model(), serial))
	b, err := console.SmartcardUnblockBegin(ctx, code, serial)
	if err != nil {
		return nil, err //nolint:wrapcheck // messages for the user.
	}
	if b.PUK == "" || b.NewPUK == "" {
		return nil, errors.New("PUK reçu de la console invalide")
	}
	p.Step(fmt.Sprintf("Déblocage du code PIN de la carte de %s.", b.Login))
	pin, err := newPIN(p, pivPINMin, pivPINMax)
	if err != nil {
		return nil, err
	}

	// The card holds the PUK LibreDS knows, or the new one when an earlier
	// unblock set it without telling the console.
	current := b.PUK
	err = card.ResetPIN(current, pin)
	if n, refused := piv.Retries(err); refused && n > 0 && b.NewPUK != b.PUK {
		current = b.NewPUK
		err = card.ResetPIN(current, pin)
	}
	if n, refused := piv.Retries(err); refused {
		if n == 0 {
			return nil, ErrPUKBlocked
		}
		return nil, fmt.Errorf("la carte refuse le PUK conservé par LibreDS (%d essai(s) restant(s)) : faites-la réinitialiser "+
			"puis enrôler à nouveau", n)
	}
	if err != nil {
		return nil, fmt.Errorf("définir le code PIN : %w", err)
	}
	p.Step("Code PIN défini.")
	if current != b.NewPUK {
		if err := card.ChangePUK(current, b.NewPUK); err != nil {
			return nil, fmt.Errorf("code PIN défini, mais le PUK n'a pas pu être remplacé (rien à refaire pour l'instant) : %w", err)
		}
		p.Step("PUK de la carte remplacé (conservé scellé par LibreDS).")
	}
	res := &UnblockResult{Login: b.Login, Confirmed: true}
	if err := console.SmartcardUnblockFinish(ctx, b.Secret); err != nil {
		res.Confirmed, res.ConfirmError = false, err
	}
	return res, nil
}
