package api

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := newLimiter(60, 3) // one token per second, burst 3
	l.now = func() time.Time { return now }
	for i := range 3 {
		if !l.allow("a") {
			t.Fatalf("request %d refused within burst", i)
		}
	}
	if l.allow("a") {
		t.Fatal("request beyond burst allowed")
	}
	if !l.allow("b") {
		t.Fatal("keys must be independent")
	}
	now = now.Add(1100 * time.Millisecond)
	if !l.allow("a") {
		t.Fatal("token not refilled after one second")
	}
}
