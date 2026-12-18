package dcproto

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// FeatureTACACS is announced by companions that serve TACACS+.
const FeatureTACACS = "tacacs"

// TACACSPort is where the controllers serve TACACS+ (TCP).
const TACACSPort = 49

// TACACS is the TACACS+ configuration of the controllers: the devices
// (switches, routers, firewalls) administrators sign in to, and the rules
// giving them a privilege level and commands.
type TACACS struct {
	// Revision changes whenever what follows does.
	Revision string         `json:"revision"`
	Domain   string         `json:"domain"`
	Devices  []TACACSDevice `json:"devices"`
	// Rules are evaluated in order: the first one whose devices include
	// the device and whose members include the user applies.
	Rules []TACACSRule `json:"rules"`
}

// TACACSDevice is a network device allowed to query the controllers.
type TACACSDevice struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address"` // IP address or CIDR network, IPv4 or IPv6
	Secret  string `json:"secret"`
}

// TACACSRule gives some users a privilege level and commands on some
// devices.
type TACACSRule struct {
	Name    string   `json:"name"`
	Devices []string `json:"devices"` // device IDs; empty: all
	// Members are the logins (lower case) of the enabled accounts in the
	// rule's groups, nested groups included.
	Members   []string `json:"members"`
	Privilege int      `json:"privilege"`
	// Allow and Deny are command patterns (TACACSCommandAllowed).
	Allow []string `json:"allow,omitempty"`
	Deny  []string `json:"deny,omitempty"`
}

// TACACSReport is the state of the TACACS+ server, sent with the policy
// request.
type TACACSReport struct {
	Running  bool          `json:"running"`
	Revision string        `json:"revision,omitempty"`
	Error    string        `json:"error,omitempty"`
	Events   []TACACSEvent `json:"events,omitempty"`
}

// TACACSEvent is a sign-in, a command authorization or an accounting
// record handled by the controller.
type TACACSEvent struct {
	At        time.Time `json:"at"`
	Device    string    `json:"device"` // device ID
	User      string    `json:"user"`
	Remote    string    `json:"remote,omitempty"` // rem_addr: where the administrator is
	Kind      string    `json:"kind"`             // login, command, accounting
	Result    string    `json:"result"`           // accept, reject; start, stop, update
	Reason    string    `json:"reason,omitempty"`
	Rule      string    `json:"rule,omitempty"`
	Privilege int       `json:"privilege,omitempty"`
	Command   string    `json:"command,omitempty"`
}

// TACACS event kinds and accounting results (accept and reject are
// RADIUSAccept and RADIUSReject).
const (
	TACACSLogin      = "login"
	TACACSCommand    = "command"
	TACACSAccounting = "accounting"

	TACACSStart  = "start"
	TACACSStop   = "stop"
	TACACSUpdate = "update"

	// ReasonCommand: the rule does not allow the command.
	ReasonCommand = "command_denied"
	// ReasonUnsupported: a request the server does not handle (password
	// change, PPP, unencrypted packets...).
	ReasonUnsupported = "unsupported"
)

// MaxTACACSPatterns bounds each list of command patterns.
const MaxTACACSPatterns = 100

// ValidTACACSPattern checks a command pattern: words separated by
// spaces, each matched exactly (case ignored) or, ending with "*", as a
// prefix; "*" alone matches any word. A pattern matches the commands
// that start with its words: "show" allows every show command.
func ValidTACACSPattern(p string) bool {
	if p == "" || utf8.RuneCountInString(p) > 128 || strings.ContainsFunc(p, unicode.IsControl) {
		return false
	}
	words := strings.Fields(p)
	if len(words) == 0 {
		return false
	}
	for _, w := range words {
		if strings.Count(w, "*") > 1 || (strings.Contains(w, "*") && !strings.HasSuffix(w, "*")) {
			return false
		}
	}
	return true
}

// NormalizeTACACSPattern returns a pattern in lower case, single spaces.
func NormalizeTACACSPattern(p string) string {
	return strings.ToLower(strings.Join(strings.Fields(p), " "))
}

// TACACSCommandAllowed tells whether a rule lets a command run: a deny
// pattern matching refuses it; otherwise, with allow patterns, one must
// match; without, every command is allowed.
func TACACSCommandAllowed(allow, deny []string, command string) bool {
	words := strings.Fields(strings.ToLower(command))
	if len(words) == 0 {
		return len(allow) == 0
	}
	for _, p := range deny {
		if patternMatches(p, words) {
			return false
		}
	}
	if len(allow) == 0 {
		return true
	}
	for _, p := range allow {
		if patternMatches(p, words) {
			return true
		}
	}
	return false
}

func patternMatches(pattern string, words []string) bool {
	pw := strings.Fields(strings.ToLower(pattern))
	if len(pw) == 0 || len(pw) > len(words) {
		return false
	}
	for i, p := range pw {
		if prefix, ok := strings.CutSuffix(p, "*"); ok {
			if !strings.HasPrefix(words[i], prefix) {
				return false
			}
		} else if p != words[i] {
			return false
		}
	}
	return true
}
