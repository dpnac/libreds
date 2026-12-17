package main

import (
	"strings"
	"testing"
)

func TestLaunchAgent(t *testing.T) {
	got := launchAgent("/Applications/A&B/libreds-cli")
	for _, want := range []string{"<string>fr.dpnac.libreds-ssh</string>", "<string>/Applications/A&amp;B/libreds-cli</string><string>ssh</string><string>login</string><string>--if-needed</string>", "<key>RunAtLoad</key><true/>"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}
