// Package gelf exports the events of LibreDS to a GELF server (Graylog):
// audit, sign-in log, sign-in attempts, refused tokens, health alerts and
// the RADIUS / TACACS+ logs.
package gelf

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Streams: the kinds of events an administrator chooses to export.
const (
	// StreamAudit: every administration action (audit), except sign-ins.
	StreamAudit = "audit"
	// StreamSignIns: sign-ins to the console, the single sign-on and the
	// applications (audit auth.login, sso.sign_in, sso.app_access).
	StreamSignIns = "sign_ins"
	// StreamAttempts: every sign-in attempt with the name typed, unknown
	// accounts included (console, single sign-on, authentication clients).
	StreamAttempts = "attempts"
	// StreamTokens: requests refused for an invalid or expired token.
	StreamTokens = "tokens"
	// StreamHealth: health alerts, raised and resolved.
	StreamHealth = "health"
	// StreamNetwork: RADIUS and TACACS+ authentications.
	StreamNetwork = "network"
)

// Streams lists the streams in display order.
func Streams() []string {
	return []string{StreamAudit, StreamSignIns, StreamAttempts, StreamTokens, StreamHealth, StreamNetwork}
}

// Syslog severities used as GELF levels.
const (
	LevelCritical = 2
	LevelError    = 3
	LevelWarning  = 4
	LevelNotice   = 5
	LevelInfo     = 6
)

// Message is one event: GELF fields without their leading underscore.
type Message struct {
	Short  string         `json:"short"`
	Time   time.Time      `json:"time"`
	Level  int            `json:"level"`
	Fields map[string]any `json:"fields,omitempty"`
}

// maxField is the longest text kept in a field (bytes); longer ones are
// cut and marked.
const maxField = 8 << 10

// fieldName is what GELF accepts after the underscore.
var fieldName = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,64}$`)

// Encode returns the GELF 1.1 JSON document of m. host is the source
// ("host" field); stream goes in _stream. Empty fields are left out; "id"
// is renamed (GELF refuses _id).
func Encode(m Message, host, stream string) ([]byte, error) {
	doc := map[string]any{
		"version":       "1.1",
		"host":          host,
		"short_message": cut(oneLine(m.Short), 1024),
		"timestamp":     float64(m.Time.UnixMilli()) / 1000,
		"level":         m.Level,
		"_stream":       stream,
		"_application":  "libreds",
	}
	if m.Short == "" {
		doc["short_message"] = stream
	}
	for k, v := range m.Fields {
		if k == "id" {
			k = "event_id"
		}
		if !fieldName.MatchString(k) {
			continue
		}
		switch x := v.(type) {
		case nil:
			continue
		case string:
			if x == "" {
				continue
			}
			v = cut(x, maxField)
		case json.RawMessage:
			if len(x) == 0 || string(x) == "null" || string(x) == "{}" {
				continue
			}
			v = cut(string(x), maxField)
		case []string:
			if len(x) == 0 {
				continue
			}
			v = cut(strings.Join(x, ","), maxField)
		case bool:
			v = fmt.Sprint(x)
		case time.Time:
			if x.IsZero() {
				continue
			}
			v = x.UTC().Format(time.RFC3339)
		}
		doc["_"+k] = v
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode gelf message: %w", err)
	}
	return b, nil
}

func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, s)
}

// cut keeps at most n bytes of s, on a character boundary.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := n - len("…[truncated]")
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i] + "…[truncated]"
}
