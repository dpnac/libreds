package elevation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/mail"
)

// approverEmails returns the addresses of the console accounts that may
// approve r, the requester's own accounts left out.
func (s *Store) approverEmails(ctx context.Context, r Request) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
SELECT DISTINCT a.email FROM accounts a
JOIN role_assignments ra ON ra.account_id = a.id JOIN roles ro ON ro.id = ra.role_id
WHERE NOT a.disabled AND a.email <> '' AND ro.permissions && ARRAY['*', 'elevation.*', 'elevation.approve']
  AND lower(a.directory_guid) <> $1 AND lower(a.username) <> $2
ORDER BY a.email`, strings.ToLower(r.UserID), strings.ToLower(r.UserLogin))
	if err != nil {
		return nil, fmt.Errorf("list approvers: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list approvers: %w", err)
	}
	return out, nil
}

func (s *Store) link(path string) string {
	if s.ConsoleURL == "" {
		return ""
	}
	return strings.TrimRight(s.ConsoleURL, "/") + path
}

func where(r Request) string {
	if r.AllHosts {
		return "tous les ordinateurs de la règle"
	}
	return fmt.Sprintf("%d ordinateur(s)", len(r.Hosts))
}

func when(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Local().Format("02/01/2006 15:04")
}

// requestMessage is the e-mail to the approvers.
func (s *Store) requestMessage(r Request, to []string) mail.Message {
	var b strings.Builder
	who := r.UserLogin
	if r.UserName != "" {
		who = r.UserName + " (" + r.UserLogin + ")"
	}
	fmt.Fprintf(&b, "%s demande une élévation temporaire.\n\n", who)
	fmt.Fprintf(&b, "Règle :        %s (%s)\n", r.RuleName, where(r))
	fmt.Fprintf(&b, "Durée :        %d h à partir de l'approbation\n", r.Hours)
	fmt.Fprintf(&b, "Motif :        %s\n", r.Reason)
	fmt.Fprintf(&b, "Répondre avant le %s, sinon la demande expire.\n", when(r.AnswerBy))
	if l := s.link("/elevation"); l != "" {
		fmt.Fprintf(&b, "\nApprouver ou refuser : %s\n", l)
	}
	b.WriteString("\nVous recevez cet e-mail car vous pouvez approuver les élévations.\n")
	return mail.Message{To: to, Subject: "[LibreDS] Demande d'élévation : " + r.UserLogin + " · " + r.RuleName, Text: b.String()}
}

// decisionMessage is the e-mail to the requester.
func (s *Store) decisionMessage(r Request, to string) mail.Message {
	var b strings.Builder
	var subject string
	switch r.Status {
	case Active:
		subject = "Élévation approuvée : " + r.RuleName
		fmt.Fprintf(&b, "Votre demande d'élévation « %s » a été approuvée par %s.\n\n", r.RuleName, r.DecidedBy)
		fmt.Fprintf(&b, "Droits accordés jusqu'au %s (%s).\n", when(r.ExpiresAt), where(r))
		b.WriteString("Les ordinateurs les appliquent à leur prochaine synchronisation (une minute au plus).\n")
		b.WriteString("Sous Windows, fermez puis rouvrez votre session pour en profiter.\n")
	case Denied:
		subject = "Élévation refusée : " + r.RuleName
		fmt.Fprintf(&b, "Votre demande d'élévation « %s » a été refusée par %s.\n", r.RuleName, r.DecidedBy)
	case Revoked:
		subject = "Élévation retirée : " + r.RuleName
		by := r.EndedBy
		if by == "" || by == audit.System.Name {
			by = "LibreDS"
		}
		fmt.Fprintf(&b, "Votre élévation « %s » a été retirée avant son terme par %s.\n", r.RuleName, by)
	case Cancelled:
		subject = "Demande d'élévation annulée : " + r.RuleName
		fmt.Fprintf(&b, "Votre demande d'élévation « %s » a été annulée : la règle a été désactivée ou supprimée.\n", r.RuleName)
	default:
		return mail.Message{}
	}
	if r.Note != "" {
		fmt.Fprintf(&b, "\nCommentaire : %s\n", r.Note)
	}
	if l := s.link("/compte#elevation"); l != "" {
		fmt.Fprintf(&b, "\nMon espace : %s\n", l)
	}
	return mail.Message{To: []string{to}, Subject: "[LibreDS] " + subject, Text: b.String()}
}

// send sends in the background and records the outcome; nothing is sent
// (nor recorded) while no SMTP server is set.
func (s *Store) send(ctx context.Context, r Request, event string, build func(ctx context.Context) (mail.Message, error)) {
	if s.Mail == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	s.mailing.Add(1)
	go func() {
		defer s.mailing.Done()
		ctx, cancel := context.WithTimeout(ctx, mailTimeout)
		defer cancel()
		m, err := build(ctx)
		if err == nil && len(m.To) == 0 {
			return
		}
		if err == nil {
			err = s.Mail.Send(ctx, m)
		}
		if errors.Is(err, mail.ErrNotConfigured) {
			return
		}
		details := map[string]any{"event": event, "to": m.To}
		outcome := audit.Success
		if err != nil {
			outcome = audit.Failure
			details["error"] = err.Error()
		}
		_ = audit.Record(ctx, s.pool, audit.Entry{Action: "elevation.notify", TargetType: TargetRequest, TargetID: r.ID,
			TargetName: targetName(r), Outcome: outcome, Details: details})
	}()
}

func (s *Store) mailApprovers(ctx context.Context, r Request) {
	s.send(ctx, r, "request", func(ctx context.Context) (mail.Message, error) {
		to, err := s.approverEmails(ctx, r)
		if err != nil || len(to) == 0 {
			return mail.Message{}, err
		}
		return s.requestMessage(r, to), nil
	})
}

func (s *Store) mailRequester(ctx context.Context, r Request) {
	s.send(ctx, r, r.Status, func(ctx context.Context) (mail.Message, error) {
		u, err := s.dir.User(ctx, r.UserID)
		if err != nil || u.Mail == "" {
			return mail.Message{}, nil //nolint:nilerr // no address: nothing to send.
		}
		return s.decisionMessage(r, u.Mail), nil
	})
}

func (s *Store) mailEnded(ctx context.Context, rs []Request) {
	for _, r := range rs {
		s.mailRequester(ctx, r)
	}
}

// WaitMail waits for the e-mails being sent.
func (s *Store) WaitMail() { s.mailing.Wait() }
