package rbac

import "testing"

func TestSetHas(t *testing.T) {
	tests := []struct {
		name    string
		granted []Permission
		check   Permission
		want    bool
	}{
		{"exact", []Permission{AuditRead}, AuditRead, true},
		{"other", []Permission{AuditRead}, AdminsWrite, false},
		{"all", []Permission{All}, AdminsWrite, true},
		{"prefix wildcard", []Permission{"admins.*"}, AdminsWrite, true},
		{"prefix wildcard other", []Permission{"admins.*"}, AuditRead, false},
		{"prefix is not substring", []Permission{"admin.*"}, AdminsWrite, false},
		{"empty", nil, AuditRead, false},
		{"implied by the wider one", []Permission{DevicesWrite}, DevicesEnroll, true},
		{"implied by a wildcard", []Permission{"devices.*"}, DevicesEnroll, true},
		{"narrower grants nothing wider", []Permission{DevicesEnroll}, DevicesWrite, false},
		{"narrower grants no read", []Permission{DevicesEnroll}, DevicesRead, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NewSet(tt.granted).Has(tt.check); got != tt.want {
				t.Errorf("Has(%s) = %v, want %v", tt.check, got, tt.want)
			}
		})
	}
}

func TestBuiltinRoles(t *testing.T) {
	ids := map[string]bool{}
	for _, r := range Builtin() {
		if ids[r.ID] {
			t.Errorf("duplicate role %s", r.ID)
		}
		ids[r.ID] = true
		if r.Name == "" || len(r.Permissions) == 0 || !r.Builtin {
			t.Errorf("incomplete role %+v", r)
		}
	}
	if !ids[GlobalAdmin] {
		t.Error("global admin role missing")
	}
}
