package gelf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/db"
)

// message builds the event of a queued row. ok is false when the event it
// refers to is gone (pruned log): the row is dropped.
func (s *Service) message(ctx context.Context, q db.Querier, e queued) (Message, bool, error) {
	if e.ref == "" {
		var m Message
		if err := json.Unmarshal(e.payload, &m); err != nil {
			s.warn("gelf event unreadable, dropped", "stream", e.stream, "err", err)
			return m, false, nil
		}
		return m, true, nil
	}
	if e.refID == nil {
		return Message{}, false, nil
	}
	var m Message
	var err error
	switch e.ref {
	case "audit":
		m, err = auditMessage(ctx, q, *e.refID)
	case "radius":
		m, err = radiusMessage(ctx, q, *e.refID)
	case "tacacs":
		m, err = tacacsMessage(ctx, q, *e.refID)
	default:
		return m, false, nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return m, false, nil
	}
	if err != nil {
		return m, false, fmt.Errorf("read %s event %d: %w", e.ref, *e.refID, err)
	}
	return m, true, nil
}

// signInActions are the audit actions of the sign-in log.
var signInActions = map[string]bool{"auth.login": true, "sso.sign_in": true, "sso.app_access": true}

func auditMessage(ctx context.Context, q db.Querier, id int64) (Message, error) {
	var at time.Time
	var actorID *string
	var actor, ip, ua, req, action, ttype, tid, tname, outcome string
	var before, after, details []byte
	err := q.QueryRow(ctx, `
SELECT occurred_at, actor_id::text, actor_name, actor_ip, user_agent, request_id, action, target_type, target_id,
    target_name, outcome, before, after, details
FROM audit_events WHERE id = $1`, id).Scan(&at, &actorID, &actor, &ip, &ua, &req, &action, &ttype, &tid, &tname,
		&outcome, &before, &after, &details)
	if err != nil {
		return Message{}, err //nolint:wrapcheck // wrapped by the caller.
	}
	f := map[string]any{
		"event_id": id, "action": action, "outcome": outcome, "actor_name": actor, "source_ip": ip,
		"user_agent": ua, "request_id": req, "target_type": ttype, "target_id": tid, "target_name": tname,
		"details": json.RawMessage(details), "before": json.RawMessage(before), "after": json.RawMessage(after),
	}
	if actorID != nil {
		f["actor_id"] = *actorID
	}
	level := LevelInfo
	if outcome == "failure" {
		level = LevelNotice
	}
	var short string
	if signInActions[action] {
		f["username"] = tname
		var d struct {
			Reason  string   `json:"reason"`
			Method  string   `json:"method"`
			Methods []string `json:"methods"`
			App     string   `json:"app"`
			Client  string   `json:"client_id"`
		}
		_ = json.Unmarshal(details, &d)
		f["reason"], f["app"], f["client_id"] = d.Reason, d.App, d.Client
		if d.Method != "" {
			f["method"] = d.Method
		} else {
			f["method"] = strings.Join(d.Methods, ",")
		}
		if outcome == "failure" {
			level = LevelWarning
		}
		short = fmt.Sprintf("%s %s: %s", action, outcome, orDash(tname))
		if ip != "" {
			short += " from " + ip
		}
	} else {
		short = fmt.Sprintf("%s %s by %s", action, outcome, orDash(actor))
		if tname != "" {
			short += ": " + tname
		}
	}
	return Message{Short: short, Time: at.UTC(), Level: level, Fields: f}, nil
}

func radiusMessage(ctx context.Context, q db.Querier, id int64) (Message, error) {
	var at time.Time
	var controller, client, user, mac, method, result, reason, rule, vlan string
	err := q.QueryRow(ctx, `
SELECT at, controller, client, username, mac, method, result, reason, rule, vlan FROM radius_events WHERE id = $1`, id).
		Scan(&at, &controller, &client, &user, &mac, &method, &result, &reason, &rule, &vlan)
	if err != nil {
		return Message{}, err //nolint:wrapcheck // wrapped by the caller.
	}
	level := LevelInfo
	if result == "reject" {
		level = LevelWarning
	}
	return Message{
		Short: fmt.Sprintf("radius %s: %s via %s", result, orDash(user), orDash(client)),
		Time:  at.UTC(), Level: level,
		Fields: map[string]any{
			"event_id": id, "protocol": "radius", "controller": controller, "client": client, "username": user,
			"mac": mac, "method": method, "result": result, "reason": reason, "rule": rule, "vlan": vlan,
		},
	}, nil
}

func tacacsMessage(ctx context.Context, q db.Querier, id int64) (Message, error) {
	var at time.Time
	var controller, device, user, remote, kind, result, reason, rule, command string
	var privilege int
	err := q.QueryRow(ctx, `
SELECT at, controller, device, username, remote, kind, result, reason, rule, privilege, command
FROM tacacs_events WHERE id = $1`, id).
		Scan(&at, &controller, &device, &user, &remote, &kind, &result, &reason, &rule, &privilege, &command)
	if err != nil {
		return Message{}, err //nolint:wrapcheck // wrapped by the caller.
	}
	level := LevelInfo
	if result == "reject" {
		level = LevelWarning
	}
	short := fmt.Sprintf("tacacs %s %s: %s on %s", kind, result, orDash(user), orDash(device))
	if command != "" {
		short += ": " + command
	}
	return Message{
		Short: short, Time: at.UTC(), Level: level,
		Fields: map[string]any{
			"event_id": id, "protocol": "tacacs", "controller": controller, "device": device, "username": user,
			"source_ip": remote, "kind": kind, "result": result, "reason": reason, "rule": rule,
			"privilege": privilege, "command": command,
		},
	}, nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
