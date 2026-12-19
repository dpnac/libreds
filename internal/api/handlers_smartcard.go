package api

import (
	"errors"
	"net/http"

	"github.com/dpnac/libreds/internal/smartcard"
	"github.com/dpnac/libreds/internal/sso"
)

// Smart cards (PIV): the authority's settings, the cards of the users and
// their life (suspend, resume, revoke), enrollment codes given by an
// administrator or taken from Mon espace, and the two calls of
// libreds-cli smartcard enroll (code, then certificate request).

func smartcardError(err error) error {
	var fe smartcard.FieldErrors
	if errors.As(err, &fe) {
		return fieldErrors(fe).err()
	}
	switch {
	case errors.Is(err, smartcard.ErrDisabled):
		return errorf(http.StatusConflict, "smartcards_disabled", "smart cards are disabled")
	case errors.Is(err, smartcard.ErrNotFound):
		return errNotFound
	case errors.Is(err, smartcard.ErrBadRequest):
		return fieldErrors{"csr": "invalid"}.err()
	case errors.Is(err, smartcard.ErrState):
		return errorf(http.StatusConflict, "smartcard_state", "not allowed in the card's current state")
	case errors.Is(err, smartcard.ErrAccount):
		return errorf(http.StatusForbidden, "smartcard_account", "this account cannot get a smart card (disabled, built-in or without UPN)")
	case errors.Is(err, smartcard.ErrTooMany):
		return errorf(http.StatusConflict, "smartcard_limit", "this account has too many cards")
	case errors.Is(err, smartcard.ErrSelfEnroll):
		return errorf(http.StatusForbidden, "smartcard_self_enroll", "enrolling from Mon espace is disabled")
	case errors.Is(err, smartcard.ErrCardInUse):
		return errorf(http.StatusConflict, "smartcard_in_use", "this card is already enrolled")
	case errors.Is(err, smartcard.ErrSelfUnblock):
		return errorf(http.StatusForbidden, "smartcard_self_unblock", "unblocking from Mon espace is disabled")
	case errors.Is(err, smartcard.ErrToken):
		return errorf(http.StatusConflict, "smartcard_token", "LibreDS keeps no PUK for a token or a file")
	case errors.Is(err, smartcard.ErrFiles):
		return errorf(http.StatusForbidden, "smartcard_files", "certificate files are not allowed")
	case errors.Is(err, smartcard.ErrWrongCard):
		return errorf(http.StatusConflict, "smartcard_other_card", "this is not the card of this code")
	}
	return err
}

func (s *Server) requireSmartcards() error {
	if s.smartcard == nil {
		return smartcardError(smartcard.ErrDisabled)
	}
	return nil
}

// requireSmartcardsOn: the enrollment calls of libreds-cli answer only
// while smart cards are enabled.
func (s *Server) requireSmartcardsOn(r *http.Request) error {
	if err := s.requireSmartcards(); err != nil {
		return err
	}
	st, err := s.smartcard.Settings(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	if !st.Enabled {
		return smartcardError(smartcard.ErrDisabled)
	}
	return nil
}

// ------------------------------------------------------------ admin

func (s *Server) smartcardSettings(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSmartcards(); err != nil {
		return err
	}
	st, err := s.smartcard.Settings(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) updateSmartcardSettings(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSmartcards(); err != nil {
		return err
	}
	var in smartcard.SettingsInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	st, err := s.smartcard.UpdateSettings(r.Context(), in)
	if err != nil {
		return smartcardError(err)
	}
	// Publish at once: the directory and the controllers follow.
	if st.Enabled {
		if err := s.smartcard.Publish(r.Context()); err != nil {
			s.log.Warn("smart card authority not published in the directory yet", "err", err)
		}
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) smartcardControllers(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSmartcards(); err != nil {
		return err
	}
	list, err := s.smartcard.Controllers(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"controllers": list})
	return nil
}

func (s *Server) listSmartcards(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSmartcards(); err != nil {
		return err
	}
	cards, err := s.smartcard.Cards(r.Context(), "")
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"cards": cards})
	return nil
}

func (s *Server) userSmartcards(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSmartcards(); err != nil {
		return err
	}
	if _, err := s.dir.User(r.Context(), r.PathValue("id")); err != nil {
		return dirError(err)
	}
	cards, err := s.smartcard.Cards(r.Context(), r.PathValue("id"))
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"cards": cards})
	return nil
}

// createSmartcardEnrollment gives a one-time code to enroll a card for a
// user (or renew one of theirs) with libreds-cli on an enrollment station.
func (s *Server) createSmartcardEnrollment(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSmartcards(); err != nil {
		return err
	}
	var in struct {
		RenewCard string `json:"renew_card"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &in); err != nil {
			return err
		}
	}
	id := r.PathValue("id")
	if err := s.guardPrivileged(r, id); err != nil {
		return err
	}
	if in.RenewCard != "" {
		if err := s.cardOf(r, in.RenewCard, id); err != nil {
			return err
		}
	}
	e, err := s.smartcard.NewEnrollment(r.Context(), id, in.RenewCard, false)
	if err != nil {
		return smartcardError(err)
	}
	writeJSON(w, http.StatusCreated, e)
	return nil
}

// createSmartcardUnblock gives a one-time code to unblock the PIN of a
// card with libreds-cli (forgotten or blocked PIN).
func (s *Server) createSmartcardUnblock(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSmartcards(); err != nil {
		return err
	}
	c, err := s.smartcard.Card(r.Context(), r.PathValue("id"))
	if err != nil {
		return smartcardError(err)
	}
	if err := s.guardPrivileged(r, c.UserID); err != nil {
		return err
	}
	u, err := s.smartcard.NewUnblock(r.Context(), c.ID, false)
	if err != nil {
		return smartcardError(err)
	}
	writeJSON(w, http.StatusCreated, u)
	return nil
}

// cardOf checks that a card belongs to a user.
func (s *Server) cardOf(r *http.Request, cardID, userID string) error {
	c, err := s.smartcard.Card(r.Context(), cardID)
	if err != nil {
		return smartcardError(err)
	}
	if c.UserID != userID {
		return errNotFound
	}
	return nil
}

// changeSmartcard suspends, resumes or revokes a card: privileged
// accounts need admins.write.
func (s *Server) changeSmartcard(action string) func(w http.ResponseWriter, r *http.Request) error {
	return func(w http.ResponseWriter, r *http.Request) error {
		if err := s.requireSmartcards(); err != nil {
			return err
		}
		var in struct {
			Reason string `json:"reason"`
		}
		if r.ContentLength != 0 {
			if err := decodeJSON(r, &in); err != nil {
				return err
			}
		}
		c, err := s.smartcard.Card(r.Context(), r.PathValue("id"))
		if err != nil {
			return smartcardError(err)
		}
		if err := s.guardPrivileged(r, c.UserID); err != nil {
			return err
		}
		switch action {
		case "suspend":
			c, err = s.smartcard.Suspend(r.Context(), c.ID, in.Reason)
		case "resume":
			c, err = s.smartcard.Resume(r.Context(), c.ID)
		default:
			if !smartcard.ValidReason(in.Reason) {
				return fieldErrors{"reason": "invalid"}.err()
			}
			c, err = s.smartcard.Revoke(r.Context(), c.ID, in.Reason)
		}
		if err != nil {
			return smartcardError(err)
		}
		writeJSON(w, http.StatusOK, c)
		return nil
	}
}

// ------------------------------------------------------------ Mon espace

func (s *Server) accountSmartcards(w http.ResponseWriter, r *http.Request) error {
	if s.smartcard == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return nil
	}
	st, err := s.smartcard.Settings(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	if !st.Enabled {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return nil
	}
	_, sess, err := s.sessionUser(r)
	if err != nil {
		return err
	}
	cards, err := s.smartcard.Cards(r.Context(), sess.UserID)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	mfa, err := s.sso.MFA(r.Context(), sess.UserID)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "self_enroll": st.SelfEnroll, "self_unblock": st.SelfUnblock, "allow_files": st.AllowFiles, "mfa": mfa.TOTP,
		"cards": cards})
	return nil
}

// accountSmartcardEnrollment gives the user a code for libreds-cli on
// their own computer, after a fresh code of their second factor.
func (s *Server) accountSmartcardEnrollment(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSmartcards(); err != nil {
		return err
	}
	var in struct {
		CurrentCode string `json:"current_code"`
		RenewCard   string `json:"renew_card"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	_, sess, err := s.sessionUser(r)
	if err != nil {
		return err
	}
	// Checked before the code is spent.
	st, err := s.smartcard.Settings(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	if !st.Enabled {
		return smartcardError(smartcard.ErrDisabled)
	}
	if !st.SelfEnroll {
		return smartcardError(smartcard.ErrSelfEnroll)
	}
	if in.RenewCard != "" {
		if err := s.cardOf(r, in.RenewCard, sess.UserID); err != nil {
			return err
		}
	}
	if err := s.sso.ProveCode(r.Context(), *sess, in.CurrentCode); err != nil {
		if errors.Is(err, sso.ErrTooManyCodes) {
			s.clearUserCookie(w)
		}
		return ssoError(err)
	}
	e, err := s.smartcard.NewEnrollment(withUserActor(r.Context(), sess), sess.UserID, in.RenewCard, true)
	if err != nil {
		return smartcardError(err)
	}
	writeJSON(w, http.StatusCreated, e)
	return nil
}

// accountSmartcardUnblock gives the user a code to unblock the PIN of one
// of their cards with libreds-cli, after a fresh code of their second
// factor.
func (s *Server) accountSmartcardUnblock(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSmartcards(); err != nil {
		return err
	}
	var in struct {
		CurrentCode string `json:"current_code"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	_, sess, err := s.sessionUser(r)
	if err != nil {
		return err
	}
	// Checked before the code is spent.
	st, err := s.smartcard.Settings(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	if !st.Enabled {
		return smartcardError(smartcard.ErrDisabled)
	}
	if !st.SelfUnblock {
		return smartcardError(smartcard.ErrSelfUnblock)
	}
	id := r.PathValue("id")
	if err := s.cardOf(r, id, sess.UserID); err != nil {
		return err
	}
	if err := s.sso.ProveCode(r.Context(), *sess, in.CurrentCode); err != nil {
		if errors.Is(err, sso.ErrTooManyCodes) {
			s.clearUserCookie(w)
		}
		return ssoError(err)
	}
	u, err := s.smartcard.NewUnblock(withUserActor(r.Context(), sess), id, true)
	if err != nil {
		return smartcardError(err)
	}
	writeJSON(w, http.StatusCreated, u)
	return nil
}

// accountRevokeSmartcard: the user declares a card lost or stolen.
func (s *Server) accountRevokeSmartcard(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSmartcards(); err != nil {
		return err
	}
	_, sess, err := s.sessionUser(r)
	if err != nil {
		return err
	}
	id := r.PathValue("id")
	if err := s.cardOf(r, id, sess.UserID); err != nil {
		return err
	}
	c, err := s.smartcard.Revoke(withUserActor(r.Context(), sess), id, smartcard.ReasonKeyCompromise)
	if err != nil {
		return smartcardError(err)
	}
	writeJSON(w, http.StatusOK, c)
	return nil
}

// ------------------------------------------------------------ libreds-cli

// smartcardEnrollBegin trades a one-time code for the session of an
// enrollment: the account and the PIV secrets to set on the card.
func (s *Server) smartcardEnrollBegin(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSmartcardsOn(r); err != nil {
		return err
	}
	var in struct {
		Code string `json:"code"`
		smartcard.CardInfo
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	b, err := s.smartcard.Begin(r.Context(), in.Code, in.CardInfo)
	if errors.Is(err, smartcard.ErrNotFound) {
		return errorf(http.StatusBadRequest, "invalid_code", "the code is unknown, expired or already used")
	}
	if err != nil {
		return smartcardError(err)
	}
	writeJSON(w, http.StatusOK, b)
	return nil
}

// smartcardEnrollIssue signs the request the card made for its key.
func (s *Server) smartcardEnrollIssue(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSmartcardsOn(r); err != nil {
		return err
	}
	var in struct {
		Secret string `json:"secret"`
		CSR    string `json:"csr"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	out, err := s.smartcard.Issue(r.Context(), in.Secret, []byte(in.CSR))
	if errors.Is(err, smartcard.ErrNotFound) {
		return errorf(http.StatusBadRequest, "invalid_code", "the enrollment is unknown, expired or already used")
	}
	if err != nil {
		return smartcardError(err)
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// smartcardUnblockBegin trades an unblock code for the card's PUKs.
func (s *Server) smartcardUnblockBegin(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSmartcardsOn(r); err != nil {
		return err
	}
	var in struct {
		Code   string `json:"code"`
		Serial string `json:"serial"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	b, err := s.smartcard.BeginUnblock(r.Context(), in.Code, in.Serial)
	if errors.Is(err, smartcard.ErrNotFound) {
		return errorf(http.StatusBadRequest, "invalid_code", "the code is unknown, expired or already used")
	}
	if err != nil {
		return smartcardError(err)
	}
	writeJSON(w, http.StatusOK, b)
	return nil
}

// smartcardUnblockFinish records that the PIN was reset and the new PUK set.
func (s *Server) smartcardUnblockFinish(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSmartcards(); err != nil {
		return err
	}
	var in struct {
		Secret string `json:"secret"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	c, err := s.smartcard.FinishUnblock(r.Context(), in.Secret)
	if errors.Is(err, smartcard.ErrNotFound) {
		return errorf(http.StatusBadRequest, "invalid_code", "the unblock is unknown, expired or already finished")
	}
	if err != nil {
		return smartcardError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"card": c.ID, "login": c.Login})
	return nil
}
