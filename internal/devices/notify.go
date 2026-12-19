package devices

import (
	"context"
	"fmt"
	"net/mail"
	"strings"
	"time"
	"unicode"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/audit"
	lmail "github.com/dpnac/libreds/internal/mail"
)

// Mailer sends e-mails (mail.Service).
type Mailer interface {
	Send(ctx context.Context, m lmail.Message) error
}

// Notification states of a device enrolled with a notify_email.
const (
	notifyNone  = ""
	notifyError = "error"
	notifyDone  = "done"
)

// notifyTimeout bounds one notification e-mail.
const notifyTimeout = 2 * time.Minute

// cleanNotifyEmail validates the address to notify: one plain address
// (no display name), or empty for none.
func cleanNotifyEmail(s string, fe FieldErrors) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || a.Name != "" || len(s) > 254 || strings.ContainsFunc(s, unicode.IsSpace) {
		fe["notify_email"] = "invalid"
		return s
	}
	return s
}

// notifyState returns the state after a sync. A device notifies once
// when it is ready (a policy applied, no error) and once on its first
// error; the restart that completes a Windows join is not an error.
func notifyState(cur, appliedRevision, errMsg string) string {
	switch {
	case cur == notifyDone:
		return cur
	case appliedRevision != "" && errMsg == "":
		return notifyDone
	case cur == notifyNone && errMsg != "" && !strings.Contains(errMsg, agentproto.RestartRequired):
		return notifyError
	}
	return cur
}

// notification is what an e-mail about a device says.
type notification struct {
	to         string
	state      string
	device     Device
	facts      agentproto.Facts
	tokenName  string
	ou         string
	errMsg     string
	enrolledAt time.Time
	at         time.Time
}

func (n notification) message(console string) lmail.Message {
	name := strings.ToUpper(n.device.Name)
	var b strings.Builder
	subject := "[LibreDS] " + name + " a rejoint le domaine"
	if n.state == notifyError {
		subject = "[LibreDS] " + name + " : enrôlement en erreur"
		fmt.Fprintf(&b, "L'ordinateur %s a été enrôlé mais signale une erreur :\n\n  %s\n\n", name, n.errMsg)
		b.WriteString("Un autre e-mail suivra quand il sera prêt.\n\n")
	} else {
		fmt.Fprintf(&b, "L'ordinateur %s a rejoint le domaine et appliqué sa politique.\n\n", name)
	}
	line := func(label, value string) {
		if value != "" {
			fmt.Fprintf(&b, "%-14s %s\n", label+" :", value)
		}
	}
	fqdn := n.device.DNSHostName
	if n.facts.FQDN != "" {
		fqdn = n.facts.FQDN
	}
	line("Nom complet", fqdn)
	line("Système", strings.TrimSpace(n.facts.OS+" "+n.facts.OSVersion))
	line("Adresses", strings.Join(n.facts.Addresses, ", "))
	line("Emplacement", n.ou)
	line("Jeton", n.tokenName)
	line("Enrôlé le", n.enrolledAt.Local().Format("02/01/2006 15:04"))
	if n.state == notifyDone {
		line("Prêt le", n.at.Local().Format("02/01/2006 15:04"))
	}
	if console != "" {
		fmt.Fprintf(&b, "\nConsole : %s/devices\n", strings.TrimRight(console, "/"))
	}
	b.WriteString("\nCet e-mail a été demandé à la création du jeton d'enrôlement.\n")
	return lmail.Message{To: []string{n.to}, Subject: subject, Text: b.String()}
}

// parentDN returns the DN of the container of the object dn.
func parentDN(dn string) string {
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++
		case ',':
			return dn[i+1:]
		}
	}
	return ""
}

// notify sends n in the background; WaitNotifications waits for it.
func (s *Service) notify(ctx context.Context, n notification, ip string) {
	if s.Mail == nil {
		return
	}
	ctx = audit.WithActor(context.WithoutCancel(ctx), audit.Actor{Name: "agent " + n.device.Name, IP: ip, RequestID: audit.ActorFrom(ctx).RequestID})
	s.notifying.Add(1)
	go func() {
		defer s.notifying.Done()
		ctx, cancel := context.WithTimeout(ctx, notifyTimeout)
		defer cancel()
		event := "ready"
		if n.state == notifyError {
			event = "error"
		}
		details := map[string]any{"to": n.to, "event": event}
		outcome := audit.Success
		if err := s.Mail.Send(ctx, n.message(s.ConsoleURL)); err != nil {
			outcome = audit.Failure
			details["error"] = err.Error()
		}
		_ = s.record(ctx, s.pool, audit.Entry{Action: "device.notify", TargetType: TargetDevice, TargetID: n.device.ID,
			TargetName: n.device.Name, Outcome: outcome, Details: details})
	}()
}

// WaitNotifications waits for the e-mails being sent.
func (s *Service) WaitNotifications() { s.notifying.Wait() }
