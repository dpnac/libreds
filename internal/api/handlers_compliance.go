package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/dpnac/libreds/internal/compliance"
)

// complianceError maps the compliance errors.
func complianceError(err error) error {
	var fe compliance.FieldErrors
	var inUse *compliance.InUseError
	switch {
	case errors.As(err, &fe):
		return fieldErrors(fe).err()
	case errors.Is(err, compliance.ErrNotFound):
		return errNotFound
	case errors.Is(err, compliance.ErrVerifying):
		return errorf(http.StatusConflict, "verification_running", "a verification of the audit chain is under way")
	case errors.Is(err, compliance.ErrClosed):
		return errorf(http.StatusConflict, "request_closed", "the request is closed")
	case errors.Is(err, compliance.ErrWrongKind):
		return errorf(http.StatusConflict, "wrong_kind", "not for this kind of request")
	case errors.Is(err, compliance.ErrExtended):
		return errorf(http.StatusConflict, "already_extended", "the deadline was already extended")
	case errors.Is(err, compliance.ErrNotExported):
		return errorf(http.StatusConflict, "not_exported", "export the data first")
	case errors.Is(err, compliance.ErrSubjectPresent):
		return errorf(http.StatusConflict, "subject_present", "delete the account from the directory first")
	case errors.Is(err, compliance.ErrConsoleAccount):
		return errorf(http.StatusConflict, "console_account", "a console account bears these names: delete it first")
	case errors.As(err, &inUse):
		e := errorf(http.StatusConflict, "identifier_in_use", "an identifier belongs to another account")
		e.Details = map[string]string{"identifier": inUse.Identifier, "login": inUse.Login}
		return e
	}
	return err
}

func (s *Server) complianceOn() error {
	if s.compliance == nil {
		return errNotFound
	}
	return nil
}

func (s *Server) getCompliance(w http.ResponseWriter, r *http.Request) error {
	if err := s.complianceOn(); err != nil {
		return err
	}
	o, err := s.compliance.Overview(r.Context())
	if err != nil {
		return complianceError(err)
	}
	writeJSON(w, http.StatusOK, o)
	return nil
}

// verifyCompliance starts a verification of the whole audit chain.
func (s *Server) verifyCompliance(w http.ResponseWriter, r *http.Request) error {
	if err := s.complianceOn(); err != nil {
		return err
	}
	if err := s.compliance.StartVerify(r.Context()); err != nil {
		return complianceError(err)
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"verifying": true})
	return nil
}

func (s *Server) listAnchors(w http.ResponseWriter, r *http.Request) error {
	if err := s.complianceOn(); err != nil {
		return err
	}
	as, err := s.compliance.Anchors(r.Context(), 200)
	if err != nil {
		return complianceError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"anchors": as})
	return nil
}

func (s *Server) updateRetention(w http.ResponseWriter, r *http.Request) error {
	if err := s.complianceOn(); err != nil {
		return err
	}
	var in compliance.RetentionInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	ret, err := s.compliance.UpdateRetention(r.Context(), in)
	if err != nil {
		return complianceError(err)
	}
	writeJSON(w, http.StatusOK, ret)
	return nil
}

// ------------------------------------------------------- requests of persons

func (s *Server) listPrivacyRequests(w http.ResponseWriter, r *http.Request) error {
	if err := s.complianceOn(); err != nil {
		return err
	}
	status := r.URL.Query().Get("status")
	switch status {
	case "", compliance.StatusOpen, compliance.StatusDone, compliance.StatusRejected:
	default:
		return fieldErrors{"status": "invalid"}.err()
	}
	list, err := s.compliance.Requests(r.Context(), status)
	if err != nil {
		return complianceError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": list})
	return nil
}

func (s *Server) createPrivacyRequest(w http.ResponseWriter, r *http.Request) error {
	if err := s.complianceOn(); err != nil {
		return err
	}
	var in compliance.RequestInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	req, err := s.compliance.CreateRequest(r.Context(), in)
	if err != nil {
		return complianceError(err)
	}
	writeJSON(w, http.StatusCreated, req)
	return nil
}

func (s *Server) getPrivacyRequest(w http.ResponseWriter, r *http.Request) error {
	if err := s.complianceOn(); err != nil {
		return err
	}
	req, err := s.compliance.Request(r.Context(), r.PathValue("id"))
	if err != nil {
		return complianceError(err)
	}
	writeJSON(w, http.StatusOK, req)
	return nil
}

func (s *Server) updatePrivacyRequest(w http.ResponseWriter, r *http.Request) error {
	if err := s.complianceOn(); err != nil {
		return err
	}
	var in compliance.RequestInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	req, err := s.compliance.UpdateRequest(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return complianceError(err)
	}
	writeJSON(w, http.StatusOK, req)
	return nil
}

type reasonBody struct {
	Reason string `json:"reason"`
}

func (s *Server) extendPrivacyRequest(w http.ResponseWriter, r *http.Request) error {
	return s.privacyReason(w, r, func(ctx context.Context, id, reason string) (compliance.Request, error) {
		return s.compliance.Extend(ctx, id, reason)
	})
}

func (s *Server) rejectPrivacyRequest(w http.ResponseWriter, r *http.Request) error {
	return s.privacyReason(w, r, func(ctx context.Context, id, reason string) (compliance.Request, error) {
		return s.compliance.Reject(ctx, id, reason)
	})
}

func (s *Server) privacyReason(w http.ResponseWriter, r *http.Request,
	fn func(ctx context.Context, id, reason string) (compliance.Request, error)) error {
	if err := s.complianceOn(); err != nil {
		return err
	}
	var body reasonBody
	if err := decodeJSON(r, &body); err != nil {
		return err
	}
	req, err := fn(r.Context(), r.PathValue("id"), body.Reason)
	if err != nil {
		return complianceError(err)
	}
	writeJSON(w, http.StatusOK, req)
	return nil
}

func (s *Server) completePrivacyRequest(w http.ResponseWriter, r *http.Request) error {
	if err := s.complianceOn(); err != nil {
		return err
	}
	req, err := s.compliance.Complete(r.Context(), r.PathValue("id"))
	if err != nil {
		return complianceError(err)
	}
	writeJSON(w, http.StatusOK, req)
	return nil
}

// exportPrivacyRequest sends what LibreDS keeps about the person, as a
// JSON file to give them.
func (s *Server) exportPrivacyRequest(w http.ResponseWriter, r *http.Request) error {
	if err := s.complianceOn(); err != nil {
		return err
	}
	data, err := s.compliance.ExportData(r.Context(), r.PathValue("id"))
	if err != nil {
		return complianceError(err)
	}
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("export: %w", err)
	}
	name := "libreds-export-" + strings.SplitN(data.RequestID, "-", 2)[0] + "-" + data.GeneratedAt.Format("20060102") + ".json"
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
	return nil
}

type eraseBody struct {
	CurrentCode string `json:"current_code"`
}

// erasePrivacyRequest erases what LibreDS keeps about a person whose
// account left the directory (code of the second factor).
func (s *Server) erasePrivacyRequest(w http.ResponseWriter, r *http.Request) error {
	if err := s.complianceOn(); err != nil {
		return err
	}
	var body eraseBody
	if err := decodeJSON(r, &body); err != nil {
		return err
	}
	// Checked before a code is spent.
	req, err := s.compliance.Request(r.Context(), r.PathValue("id"))
	switch {
	case err != nil:
		return complianceError(err)
	case req.Kind != compliance.KindErase:
		return complianceError(compliance.ErrWrongKind)
	case req.Status != compliance.StatusOpen:
		return complianceError(compliance.ErrClosed)
	}
	if err := s.requireInteractive(r); err != nil {
		return err
	}
	if err := s.confirmCode(w, r, body.CurrentCode); err != nil {
		return err
	}
	req, err = s.compliance.Erase(r.Context(), r.PathValue("id"))
	if err != nil {
		return complianceError(err)
	}
	writeJSON(w, http.StatusOK, req)
	return nil
}
