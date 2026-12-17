package sso

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestRelayLogs(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	in := strings.Join([]string{
		`{"level":"info","msg":"started handling request","http_request":{"method":"POST","path":"/oauth2/token"}}`,
		`{"level":"info","msg":"access denied","error":{"message":"invalid_client","reason":"method 'client_secret_post' was requested"},` +
			`"http_request":{"method":"POST","path":"/oauth2/token","headers":{"authorization":"Value is sensitive and has been redacted."}}}`,
		`{"level":"error","msg":"database down"}`,
		`not json`,
	}, "\n")
	relayLogs(strings.NewReader(in), log, &lineTail{})
	out := buf.String()
	for _, want := range []string{
		`level=WARN msg="SSO request refused"`, `request="POST /oauth2/token"`, "client_secret_post",
		`level=ERROR msg="database down"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"started handling request", "not json", "redacted"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("%q relayed at info:\n%s", unwanted, out)
		}
	}
}
