package agent

import (
	"slices"
	"testing"
)

func TestMergeAllowlist(t *testing.T) {
	for _, tc := range []struct {
		cur           string
		want, managed []string
		list          string
		mine          []string
	}{
		{"", []string{"sso.example.test"}, nil, "sso.example.test", []string{"sso.example.test"}},
		{"intranet.example.test", []string{"SSO.example.test"}, nil, "intranet.example.test,sso.example.test", []string{"sso.example.test"}},
		// Set by someone else first: kept, not managed.
		{"sso.example.test", []string{"sso.example.test"}, nil, "sso.example.test", nil},
		// Managed and still wanted.
		{"a.example.test,sso.example.test", []string{"sso.example.test"}, []string{"sso.example.test"}, "a.example.test,sso.example.test", []string{"sso.example.test"}},
		// No longer wanted: removed, others kept.
		{"a.example.test, sso.example.test", nil, []string{"sso.example.test"}, "a.example.test", nil},
		// The name changed.
		{"old.example.test", []string{"new.example.test"}, []string{"old.example.test"}, "new.example.test", []string{"new.example.test"}},
		{"", nil, nil, "", nil},
	} {
		list, mine := MergeAllowlist(tc.cur, tc.want, tc.managed)
		if list != tc.list || !slices.Equal(mine, tc.mine) {
			t.Errorf("MergeAllowlist(%q, %v, %v) = %q, %v; want %q, %v", tc.cur, tc.want, tc.managed, list, mine, tc.list, tc.mine)
		}
	}
}
