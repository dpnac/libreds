package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
)

// maxBodyBytes bounds JSON request bodies.
const maxBodyBytes = 1 << 20

// Error is the JSON error body: {"error": {"code": "...", "message": "..."}}.
// Codes are stable identifiers the console translates; messages are
// English, for API clients and logs.
type Error struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func errorf(status int, code, format string, args ...any) *Error {
	return &Error{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

var (
	errUnauthorized = errorf(http.StatusUnauthorized, "unauthorized", "authentication required")
	errNotFound     = errorf(http.StatusNotFound, "not_found", "resource not found")
	errRateLimited  = errorf(http.StatusTooManyRequests, "rate_limited", "too many requests, retry later")
	// errTooManyCodes: the pending sign-in ended after too many wrong
	// codes (or the account is locked); the password must be typed again.
	errTooManyCodes = errorf(http.StatusUnauthorized, "too_many_codes", "too many wrong codes: sign in again")
	// A change of the second factor needs a code of the current one.
	errInvalidCurrentCode = errorf(http.StatusUnprocessableEntity, "invalid_current_code",
		"a code of the current second factor (authenticator app or recovery code) is required")
)

func forbidden(perm string) *Error {
	e := errorf(http.StatusForbidden, "forbidden", "missing permission %s", perm)
	e.Details = map[string]string{"permission": perm}
	return e
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

// writeError renders err. Unknown errors become a 500 whose details are
// only logged.
func writeError(w http.ResponseWriter, r *http.Request, log *slog.Logger, err error) {
	var apiErr *Error
	if !errors.As(err, &apiErr) {
		log.Error("request failed", "method", r.Method, "path", r.URL.Path, "request_id", requestID(r.Context()), "err", err)
		apiErr = errorf(http.StatusInternalServerError, "internal", "internal error (request %s)", requestID(r.Context()))
	}
	writeJSON(w, apiErr.Status, map[string]*Error{"error": apiErr})
}

// decodeJSON reads a JSON object into v, refusing unknown fields, trailing
// data and oversized bodies.
func decodeJSON(r *http.Request, v any) error {
	return decodeJSONMax(r, v, maxBodyBytes)
}

// decodeJSONMax is decodeJSON with a larger body limit (images).
func decodeJSONMax(r *http.Request, v any, maxBytes int64) error {
	if ct := r.Header.Get("Content-Type"); ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil || mt != "application/json" {
			return errorf(http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		}
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBytes+1))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return errorf(http.StatusBadRequest, "invalid_json", "request body is empty")
		}
		msg := err.Error()
		if strings.HasPrefix(msg, "json: unknown field") {
			return errorf(http.StatusBadRequest, "invalid_json", "%s", msg)
		}
		return errorf(http.StatusBadRequest, "invalid_json", "malformed JSON body")
	}
	if dec.More() {
		return errorf(http.StatusBadRequest, "invalid_json", "unexpected data after JSON object")
	}
	return nil
}

// fieldErrors collects validation problems keyed by JSON field name.
type fieldErrors map[string]string

func (f fieldErrors) add(field, code string) { f[field] = code }

func (f fieldErrors) err() error {
	if len(f) == 0 {
		return nil
	}
	e := errorf(http.StatusUnprocessableEntity, "validation_failed", "invalid fields")
	e.Details = map[string]any{"fields": map[string]string(f)}
	return e
}
