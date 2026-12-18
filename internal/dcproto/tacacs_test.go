package dcproto

import "testing"

func TestTACACSCommandAllowed(t *testing.T) {
	for _, tc := range []struct {
		allow, deny []string
		cmd         string
		want        bool
	}{
		{nil, nil, "configure terminal", true},
		{nil, []string{"reload"}, "reload in 5", false},
		{nil, []string{"reload"}, "reloadx", true},
		{[]string{"show"}, nil, "show ip interface brief", true},
		{[]string{"show"}, nil, "SHOW Version", true},
		{[]string{"show"}, nil, "configure terminal", false},
		{[]string{"show"}, []string{"show running-config"}, "show running-config all", false},
		{[]string{"show"}, []string{"show run*"}, "show running-config", false},
		{[]string{"show ip*"}, nil, "show ipv6 route", true},
		{[]string{"show ip*"}, nil, "show interfaces", false},
		{[]string{"* version"}, nil, "show version", true},
		{[]string{"*"}, []string{"write erase"}, "write erase", false},
		{[]string{"*"}, nil, "anything at all", true},
		{[]string{"show version detail"}, nil, "show version", false},
		{[]string{"show"}, nil, "", false},
		{nil, nil, "", true},
	} {
		if got := TACACSCommandAllowed(tc.allow, tc.deny, tc.cmd); got != tc.want {
			t.Errorf("allow %v deny %v %q = %v", tc.allow, tc.deny, tc.cmd, got)
		}
	}
	for p, want := range map[string]bool{"show": true, "show run*": true, "*": true, "sh*w": false, "a**": false, "": false, "   ": false, "a\x00": false} {
		if ValidTACACSPattern(p) != want {
			t.Errorf("ValidTACACSPattern(%q) != %v", p, want)
		}
	}
}
