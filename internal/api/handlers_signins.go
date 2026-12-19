package api

import (
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/rbac"
	"github.com/dpnac/libreds/internal/sso"
)

// Sign-in log: the sign-ins to the console, to the single sign-on and
// to the applications, read from the audit.

const (
	// signInSummaryPeriod is the period of the counters of the log.
	signInSummaryPeriod = 24 * time.Hour
	// repeatedFailures is the number of failures of one name from one
	// address that the summary reports.
	repeatedFailures = 3
	maxRepeated      = 20
)

func (s *Server) listSignIns(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	f := audit.SignInFilter{
		Source:    q.Get("source"),
		Outcome:   audit.Outcome(q.Get("outcome")),
		AccountID: q.Get("account_id"),
		Query:     q.Get("q"),
	}
	fe := fieldErrors{}
	if f.Source != "" && !slices.Contains(audit.SignInSources(), f.Source) {
		fe.add("source", "invalid")
	}
	if f.Outcome != "" && f.Outcome != audit.Success && f.Outcome != audit.Failure {
		fe.add("outcome", "invalid")
	}
	if len(f.Query) > 256 {
		fe.add("q", "too_long")
	}
	for name, dst := range map[string]*time.Time{"since": &f.Since, "until": &f.Until} {
		if v := q.Get(name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				fe.add(name, "invalid")
				continue
			}
			*dst = t
		}
	}
	var limit int64
	for name, dst := range map[string]*int64{"before": &f.BeforeID, "limit": &limit} {
		if v := q.Get(name); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 1 {
				fe.add(name, "invalid")
				continue
			}
			*dst = n
		}
	}
	if limit > 500 {
		fe.add("limit", "too_large")
	}
	if err := fe.err(); err != nil {
		return err
	}
	f.Limit = int(limit)
	if f.Limit == 0 {
		f.Limit = 50
	}
	list, err := audit.SignIns(r.Context(), s.pool, f)
	if err != nil {
		return err
	}
	resp := map[string]any{"sign_ins": nonNil(list)}
	if len(list) == f.Limit {
		resp["next_before"] = list[len(list)-1].ID
	}
	if f.BeforeID == 0 {
		sum, err := audit.SummarizeSignIns(r.Context(), s.pool, time.Now().Add(-signInSummaryPeriod), repeatedFailures, maxRepeated)
		if err != nil {
			return err
		}
		resp["summary"] = sum
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

// mfaOverview lists the second factor of the directory users (with the
// single sign-on) and of the console accounts (with admins.read).
func (s *Server) mfaOverview(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	resp := map[string]any{"sso_enabled": false, "require_mfa": false, "users": []sso.UserMFA{}}
	if s.sso != nil {
		st, err := s.sso.Settings(ctx)
		if err != nil {
			return err
		}
		resp["sso_enabled"], resp["require_mfa"] = st.Enabled, st.RequireMFA
		us, err := s.dir.Users(ctx)
		if err != nil {
			return dirError(err)
		}
		list, err := s.sso.MFAOverview(ctx, us)
		if err != nil {
			return err
		}
		resp["users"] = list
	}
	resp["console_require_totp"] = s.auth.RequireTOTP()
	if p := principalFrom(ctx); p != nil && p.perms.Has(rbac.AdminsRead) {
		admins, err := s.auth.AccountsMFA(ctx)
		if err != nil {
			return err
		}
		resp["admins"] = nonNil(admins)
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}
