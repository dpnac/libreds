package sso

import (
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrReauth means the application asks for a fresh sign-in (prompt=login,
// or max_age shorter than the age of the session): the password must be
// typed again before the request is answered.
var ErrReauth = errors.New("sso: the application asks to sign in again")

// challengeTTL bounds how long the first sight of a login request is kept
// (Hydra's login requests expire sooner).
const challengeTTL = time.Hour

// challengeTimes remembers when a login request was first seen: a session
// opened after that moment is a sign-in made for this request.
type challengeTimes struct {
	mu     sync.Mutex
	seen   map[string]time.Time
	lastGC time.Time
}

func (c *challengeTimes) first(challenge string, now time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = map[string]time.Time{}
	}
	if now.Sub(c.lastGC) > 10*time.Minute {
		for k, t := range c.seen {
			if now.Sub(t) > challengeTTL {
				delete(c.seen, k)
			}
		}
		c.lastGC = now
	}
	t, ok := c.seen[challenge]
	if !ok {
		t = now
		c.seen[challenge] = t
	}
	return t
}

// reauthRequired tells whether a session may answer an authorization
// request (its URL as Hydra gives it): with prompt=login or max_age=0, the
// session must have been opened (password typed) after the request was
// first seen; with max_age, it must not be older than that.
func reauthRequired(requestURL string, sessionStart, requestSeen, now time.Time) bool {
	u, err := url.Parse(requestURL)
	if err != nil {
		return false
	}
	q := u.Query()
	if slices.Contains(strings.Fields(q.Get("prompt")), "login") {
		return !sessionStart.After(requestSeen)
	}
	if !q.Has("max_age") {
		return false
	}
	maxAge, err := strconv.ParseInt(strings.TrimSpace(q.Get("max_age")), 10, 64)
	if err != nil || maxAge < 0 {
		return false
	}
	if maxAge == 0 {
		return !sessionStart.After(requestSeen)
	}
	return now.Sub(sessionStart) > time.Duration(maxAge)*time.Second
}
