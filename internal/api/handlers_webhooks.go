package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/dpnac/libreds/internal/webhooks"
)

// ------------------------------------------------------------------ webhooks

// webhookError maps the webhook errors.
func webhookError(err error) error {
	var fe webhooks.FieldErrors
	switch {
	case errors.As(err, &fe):
		return fieldErrors(fe).err()
	case errors.Is(err, webhooks.ErrNotFound):
		return errNotFound
	case errors.Is(err, webhooks.ErrTooMany):
		return errorf(http.StatusConflict, "too_many_webhooks", "at most %d webhooks", webhooks.MaxWebhooks)
	case errors.Is(err, webhooks.ErrPending):
		return errorf(http.StatusConflict, "delivery_pending", "the delivery is already waiting to be sent")
	}
	return err
}

func (s *Server) webhooksOn() error {
	if s.webhooks == nil {
		return errNotFound
	}
	return nil
}

func (s *Server) listWebhooks(w http.ResponseWriter, r *http.Request) error {
	if err := s.webhooksOn(); err != nil {
		return err
	}
	list, err := s.webhooks.List(r.Context())
	if err != nil {
		return webhookError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"webhooks": list})
	return nil
}

func (s *Server) getWebhook(w http.ResponseWriter, r *http.Request) error {
	if err := s.webhooksOn(); err != nil {
		return err
	}
	hook, err := s.webhooks.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		return webhookError(err)
	}
	writeJSON(w, http.StatusOK, hook)
	return nil
}

func (s *Server) createWebhook(w http.ResponseWriter, r *http.Request) error {
	if err := s.webhooksOn(); err != nil {
		return err
	}
	var in webhooks.Input
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	created, err := s.webhooks.Create(r.Context(), in)
	if err != nil {
		return webhookError(err)
	}
	writeJSON(w, http.StatusCreated, created)
	return nil
}

func (s *Server) updateWebhook(w http.ResponseWriter, r *http.Request) error {
	if err := s.webhooksOn(); err != nil {
		return err
	}
	var in webhooks.Input
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	hook, err := s.webhooks.Update(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return webhookError(err)
	}
	writeJSON(w, http.StatusOK, hook)
	return nil
}

func (s *Server) deleteWebhook(w http.ResponseWriter, r *http.Request) error {
	if err := s.webhooksOn(); err != nil {
		return err
	}
	if err := s.webhooks.Delete(r.Context(), r.PathValue("id")); err != nil {
		return webhookError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) rotateWebhookSecret(w http.ResponseWriter, r *http.Request) error {
	if err := s.webhooksOn(); err != nil {
		return err
	}
	created, err := s.webhooks.RotateSecret(r.Context(), r.PathValue("id"))
	if err != nil {
		return webhookError(err)
	}
	writeJSON(w, http.StatusOK, created)
	return nil
}

func (s *Server) testWebhook(w http.ResponseWriter, r *http.Request) error {
	if err := s.webhooksOn(); err != nil {
		return err
	}
	a, err := s.webhooks.Test(r.Context(), r.PathValue("id"))
	if err != nil {
		return webhookError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": a.OK(), "status": a.Status, "error": a.Error, "duration_ms": a.DurationMS})
	return nil
}

func (s *Server) listWebhookDeliveries(w http.ResponseWriter, r *http.Request) error {
	if err := s.webhooksOn(); err != nil {
		return err
	}
	q := r.URL.Query()
	before, limit := int64(0), 0
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			return fieldErrors{"before": "invalid"}.err()
		}
		before = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			return fieldErrors{"limit": "invalid"}.err()
		}
		limit = n
	}
	list, err := s.webhooks.Deliveries(r.Context(), r.PathValue("id"), before, limit)
	if err != nil {
		return webhookError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"deliveries": list})
	return nil
}

func (s *Server) retryWebhookDelivery(w http.ResponseWriter, r *http.Request) error {
	if err := s.webhooksOn(); err != nil {
		return err
	}
	id, err := strconv.ParseInt(r.PathValue("delivery"), 10, 64)
	if err != nil || id < 1 {
		return errNotFound
	}
	if err := s.webhooks.Retry(r.Context(), r.PathValue("id"), id); err != nil {
		return webhookError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
