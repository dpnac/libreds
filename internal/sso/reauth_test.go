package sso

import (
	"testing"
	"time"
)

func TestReauthRequired(t *testing.T) {
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	seen := now.Add(-time.Minute)
	old, fresh := now.Add(-10*time.Minute), now.Add(-30*time.Second)
	base := "https://sso.example.test/oauth2/auth?client_id=wiki&response_type=code"
	for _, tc := range []struct {
		query string
		start time.Time
		want  bool
	}{
		{"", old, false},
		{"&prompt=consent", old, false},
		{"&prompt=login", old, true},
		{"&prompt=login", fresh, false},
		{"&prompt=consent+login", old, true},
		{"&max_age=0", old, true},
		{"&max_age=0", fresh, false},
		{"&max_age=3600", old, false},
		{"&max_age=300", old, true},
		{"&max_age=300", fresh, false},
		{"&max_age=abc", old, false},
		{"&max_age=-5", old, false},
	} {
		if got := reauthRequired(base+tc.query, tc.start, seen, now); got != tc.want {
			t.Errorf("%q, session %v: got %v, want %v", tc.query, now.Sub(tc.start), got, tc.want)
		}
	}
	var c challengeTimes
	first := c.first("a", now)
	if c.first("a", now.Add(time.Minute)) != first || c.first("b", now.Add(time.Minute)) != now.Add(time.Minute) {
		t.Error("first sight of a challenge not kept")
	}
	if c.first("a", now.Add(2*time.Hour)) != now.Add(2*time.Hour) {
		t.Error("old challenge not forgotten")
	}
}
