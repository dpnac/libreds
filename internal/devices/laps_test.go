package devices

import (
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
)

func TestLAPSDue(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	st := Settings{LAPSMaxAgeDays: 30, LAPSAfterReadHours: 8}
	pw := []byte("sealed")
	tests := []struct {
		name string
		st   Settings
		l    lapsRow
		want string
	}{
		{"none yet", st, lapsRow{}, LAPSInitial},
		{"fresh", st, lapsRow{password: pw, setAt: at(-24 * time.Hour)}, ""},
		{"too old", st, lapsRow{password: pw, setAt: at(-30 * 24 * time.Hour)}, LAPSAge},
		{"shown 9 h ago", st, lapsRow{password: pw, setAt: at(-48 * time.Hour), revealedAt: at(-9 * time.Hour)}, LAPSRead},
		{"shown 2 h ago", st, lapsRow{password: pw, setAt: at(-48 * time.Hour), revealedAt: at(-2 * time.Hour)}, ""},
		{"shown before the change", st, lapsRow{password: pw, setAt: at(-time.Hour), revealedAt: at(-48 * time.Hour)}, ""},
		{"no change after reading", Settings{LAPSMaxAgeDays: 30}, lapsRow{password: pw, setAt: at(-48 * time.Hour), revealedAt: at(-40 * time.Hour)}, ""},
		{"failed recently", st, lapsRow{errorAt: at(-10 * time.Minute)}, ""},
		{"failed long ago", st, lapsRow{errorAt: at(-2 * time.Hour)}, LAPSInitial},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.st.due(tt.l, now); got != tt.want {
				t.Errorf("due = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLAPSStatus(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	set, read := now.Add(-48*time.Hour), now.Add(-time.Hour)
	st := Settings{LAPSWindows: true, LAPSMaxAgeDays: 30, LAPSAfterReadHours: 8}
	win := agentproto.Facts{Platform: agentproto.PlatformWindows, Features: []string{agentproto.FeatureLAPS}}
	s := st.status(lapsRow{account: "Administrateur", password: []byte("x"), setAt: &set, revealedAt: &read}, st.lapsEnabled(win), lapsSupported(win))
	if !s.Enabled || !s.Supported || s.NextChange == nil || !s.NextChange.Equal(read.Add(8*time.Hour)) {
		t.Fatalf("status = %+v", s)
	}
	if s := st.status(lapsRow{}, st.lapsEnabled(agentproto.Facts{}), lapsSupported(agentproto.Facts{})); s.Enabled || s.Supported {
		t.Fatalf("Linux status = %+v", s)
	}
}
