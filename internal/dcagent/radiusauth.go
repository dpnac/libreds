package dcagent

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/dpnac/libreds/internal/dcproto"
)

// FreeRADIUS runs `libreds-dc radius-helper` (as freerad) for each
// password check and authorization; the helper asks the companion (root)
// through a Unix socket readable by the freerad group.

// radiusRequest is a helper's question.
type radiusRequest struct {
	Mode   string `json:"mode"`   // pap, mschap, authz
	Method string `json:"method"` // pap, mschap, peap
	Client string `json:"client"`
	User   string `json:"user"`
	MAC    string `json:"mac,omitempty"`
	// Password (pap) or Challenge and Response (mschap, hex).
	Password  string `json:"password,omitempty"`
	Challenge string `json:"challenge,omitempty"`
	Response  string `json:"response,omitempty"`
	// Serial is the client certificate's (EAP-TLS, authz tls).
	Serial string `json:"serial,omitempty"`
}

// radiusAnswer is the companion's answer.
type radiusAnswer struct {
	OK bool `json:"ok"`
	// NTKey is the MS-CHAP session key (hash of the NT hash), hex.
	NTKey string `json:"nt_key,omitempty"`
	// Message is the failure, in ntlm_auth's words for rlm_mschap.
	Message string `json:"message,omitempty"`
	// Reply are the attributes for FreeRADIUS (VLAN).
	Reply []string `json:"reply,omitempty"`
}

// radiusConns bounds the helpers answered at once.
const radiusConns = 32

// ServeRADIUS answers the helpers until ctx ends.
func (a *Agent) ServeRADIUS(ctx context.Context) error {
	path := a.Paths.RADIUSSocket
	if err := mkdirPublic(filepath.Dir(path)); err != nil { // the helper (freerad) must reach the socket.
		return fmt.Errorf("RADIUS socket: %w", err)
	}
	_ = os.Remove(path)
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "unix", path)
	if err != nil {
		return fmt.Errorf("RADIUS socket: %w", err)
	}
	defer l.Close()
	if err := os.Chmod(path, 0o660); err != nil { //nolint:gosec // FreeRADIUS (group freerad) must connect.
		return fmt.Errorf("RADIUS socket: %w", err)
	}
	if gid := freeradGID(); gid >= 0 {
		if err := os.Chown(path, 0, gid); err != nil {
			return fmt.Errorf("RADIUS socket: %w", err)
		}
	}
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	sem := make(chan struct{}, radiusConns)
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			a.Log.Warn("RADIUS socket", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		sem <- struct{}{}
		go func() {
			defer func() { <-sem }()
			a.serveRADIUSConn(ctx, c)
		}()
	}
}

func (a *Agent) serveRADIUSConn(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	var req radiusRequest
	if err := json.NewDecoder(io.LimitReader(c, 16<<10)).Decode(&req); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ans := a.answerRADIUS(ctx, req)
	_ = json.NewEncoder(c).Encode(ans)
}

// answerRADIUS checks a password or authorizes a user, and records the
// decisions.
func (a *Agent) answerRADIUS(ctx context.Context, req radiusRequest) radiusAnswer {
	p, netbios := a.currentRADIUS()
	user := normalizeRADIUSUser(req.User)
	ev := dcproto.RADIUSEvent{Client: req.Client, User: clipText(user, 256), MAC: clipText(req.MAC, 64), Method: req.Method, Result: dcproto.RADIUSReject}
	if user == "" {
		ev.User = clipText(req.User, 256)
	}
	if p == nil {
		// RADIUS is off: FreeRADIUS still runs while it stops.
		return radiusAnswer{Message: "RADIUS disabled"}
	}
	switch req.Mode {
	case "pap", "mschap":
		var challenge, response []byte
		if req.Mode == "pap" {
			challenge = make([]byte, 8)
			_, _ = rand.Read(challenge)
			response = ntResponse(req.Password, challenge)
		} else {
			var err1, err2 error
			challenge, err1 = hex.DecodeString(req.Challenge)
			response, err2 = hex.DecodeString(req.Response)
			if err1 != nil || err2 != nil || len(challenge) != 8 || len(response) != 24 {
				return radiusAnswer{Message: "invalid MS-CHAP challenge"}
			}
		}
		if user == "" || (req.Mode == "pap" && req.Password == "") {
			ev.Reason = dcproto.ReasonUnknown
			a.recordRADIUS(ev)
			return radiusAnswer{Message: ntlmMessage(dcproto.ReasonUnknown)}
		}
		key, reason, err := a.ntlmCheck(ctx, netbios, user, challenge, response)
		if err != nil {
			a.Log.Warn("RADIUS: ntlm_auth failed", "user", user, "err", err)
			ev.Reason = dcproto.ReasonError
			a.recordRADIUS(ev)
			return radiusAnswer{Message: "ntlm_auth: " + err.Error()}
		}
		if reason != "" {
			ev.Reason = reason
			a.recordRADIUS(ev)
			return radiusAnswer{Message: ntlmMessage(reason)}
		}
		return radiusAnswer{OK: true, NTKey: key}
	case "authz":
		if req.Method == "tls" {
			// The account is the card's, whatever identity the device sent.
			login, ok := certificateLogin(p, req.Serial)
			if !ok {
				ev.Reason = dcproto.ReasonCertificate
				a.recordRADIUS(ev)
				return radiusAnswer{Message: "certificate refused"}
			}
			user, ev.User = login, login
		}
		rule, ok := authorizeRADIUS(p, req.Client, user)
		if !ok {
			ev.Reason = dcproto.ReasonNoRule
			a.recordRADIUS(ev)
			return radiusAnswer{Message: "no rule gives access"}
		}
		ev.Result, ev.Rule, ev.VLAN = dcproto.RADIUSAccept, rule.Name, rule.VLAN
		a.recordRADIUS(ev)
		return radiusAnswer{OK: true, Reply: vlanReply(rule.VLAN)}
	}
	return radiusAnswer{Message: "unknown mode"}
}

// authorizeRADIUS returns the first rule giving user access through
// client.
func authorizeRADIUS(p *dcproto.RADIUS, client, user string) (dcproto.RADIUSRule, bool) {
	if user == "" {
		return dcproto.RADIUSRule{}, false
	}
	for _, r := range p.Rules {
		if len(r.Clients) > 0 && !slices.Contains(r.Clients, client) {
			continue
		}
		if slices.Contains(r.Members, user) {
			return r, true
		}
	}
	return dcproto.RADIUSRule{}, false
}

// certificateLogin returns the account of an EAP-TLS certificate: one
// of the active cards' current certificates.
func certificateLogin(p *dcproto.RADIUS, serial string) (string, bool) {
	serial = dcproto.CertificateSerial(serial)
	if serial == "" || p.ClientCA == "" {
		return "", false
	}
	for _, c := range p.Certificates {
		if dcproto.CertificateSerial(c.Serial) == serial && c.Login != "" {
			return strings.ToLower(c.Login), true
		}
	}
	return "", false
}

// vlanReply are the attributes putting the device in a VLAN (RFC 3580).
func vlanReply(vlan string) []string {
	if vlan == "" || len(vlan) > 32 || strings.ContainsFunc(vlan, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("_.-", r)
	}) {
		return nil
	}
	return []string{"Tunnel-Type = VLAN", "Tunnel-Medium-Type = IEEE-802", `Tunnel-Private-Group-Id = "` + vlan + `"`}
}

// normalizeRADIUSUser returns the login of DOMAIN\login or
// login@realm, lower case ("" for names no account has).
func normalizeRADIUSUser(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\\'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[:i]
	}
	if s == "" || len(s) > 256 || strings.ContainsFunc(s, unicode.IsControl) || strings.ContainsAny(s, "/:") {
		return ""
	}
	return strings.ToLower(s)
}

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// ntlmCheck asks Samba (ntlm_auth, ntlm-server-1 protocol on its standard
// input: nothing on its command line) whether response answers challenge
// for user. It returns the session key, or the reason of a refusal.
func (a *Agent) ntlmCheck(ctx context.Context, netbios, user string, challenge, response []byte) (string, string, error) {
	in := fmt.Sprintf("Username:: %s\nNT-Domain: %s\nLANMAN-Challenge: %x\nNT-Response: %x\nRequest-User-Session-Key: Yes\n.\n",
		base64.StdEncoding.EncodeToString([]byte(user)), netbios, challenge, response)
	run := a.ntlmAuth
	if run == nil {
		run = a.execNTLMAuth
	}
	out, err := run(ctx, in)
	if err != nil {
		return "", "", err
	}
	ok, key, msg := false, "", ""
	for _, line := range strings.Split(out, "\n") {
		k, v, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Authenticated":
			ok = v == "Yes"
		case "User-Session-Key":
			key = strings.ToLower(v)
		case "Authentication-Error":
			msg = v
		}
	}
	if ok {
		if len(key) != 32 {
			return "", "", errors.New("pas de clé de session")
		}
		return key, "", nil
	}
	return "", ntlmReason(msg), nil
}

func (a *Agent) execNTLMAuth(ctx context.Context, input string) (string, error) {
	cmd := exec.CommandContext(ctx, "ntlm_auth", "--configfile="+a.Paths.SambaConf, "--helper-protocol=ntlm-server-1", "--allow-mschapv2") //nolint:gosec // path from Paths.
	cmd.Stdin = strings.NewReader(input)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%w : %s", err, firstLine(string(out)))
	}
	return string(out), nil
}

// ntlmReason maps Samba's description of an NT status to a reason.
func ntlmReason(msg string) string {
	m := strings.ToLower(msg)
	switch {
	case strings.Contains(m, "currently disabled"):
		return dcproto.ReasonDisabled
	case strings.Contains(m, "locked"):
		return dcproto.ReasonLocked
	case strings.Contains(m, "account has expired"):
		return dcproto.ReasonAccount
	case strings.Contains(m, "password has expired"), strings.Contains(m, "must be changed"):
		return dcproto.ReasonExpired
	case strings.Contains(m, "does not exist"):
		return dcproto.ReasonUnknown
	case m == "", strings.Contains(m, "password is not correct"), strings.Contains(m, "password is incorrect"), strings.Contains(m, "logon failure"):
		return dcproto.ReasonPassword
	}
	return dcproto.ReasonError
}

// ntlmMessage is ntlm_auth's wording, which rlm_mschap reads.
func ntlmMessage(reason string) string {
	switch reason {
	case dcproto.ReasonDisabled:
		return "Account disabled (0xc0000072)"
	case dcproto.ReasonLocked:
		return "Account locked out (0xc0000234)"
	case dcproto.ReasonExpired:
		return "Password expired (0xc0000071)"
	case dcproto.ReasonAccount:
		return "Account expired (0xc0000193)"
	}
	return "Logon failure (0xc000006d)"
}

// --------------------------------------------------------------- helper

// RADIUSHelper is `libreds-dc radius-helper SOCKET MODE METHOD CLIENT
// [USER CHALLENGE RESPONSE]`, run by FreeRADIUS: rlm_exec for pap and
// authz (attributes in the environment), rlm_mschap for mschap. It
// returns the exit status: 0 accept, 1 reject, 2 failure.
func RADIUSHelper(args []string, getenv func(string) string, stdout io.Writer) int {
	if len(args) < 4 {
		fmt.Fprintln(stdout, "usage: radius-helper SOCKET MODE METHOD CLIENT [USER CHALLENGE RESPONSE]")
		return 2
	}
	req := radiusRequest{Mode: args[1], Method: args[2], Client: args[3], MAC: unquoteRADIUS(getenv("CALLING_STATION_ID"))}
	switch req.Mode {
	case "mschap":
		if len(args) < 7 {
			fmt.Fprintln(stdout, "missing MS-CHAP arguments")
			return 2
		}
		req.User, req.Challenge, req.Response = args[4], args[5], args[6]
	case "pap", "authz":
		req.User = unquoteRADIUS(getenv("USER_NAME"))
		if req.Method == "tls" {
			req.Serial = unquoteRADIUS(getenv("TLS_CLIENT_CERT_SERIAL"))
		}
		if req.Mode == "pap" {
			req.Password = unquoteRADIUS(getenv("USER_PASSWORD"))
		}
	default:
		fmt.Fprintln(stdout, "unknown mode")
		return 2
	}
	var d net.Dialer
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "unix", args[0])
	if err != nil {
		fmt.Fprintln(stdout, "libreds-dc unreachable:", err)
		return 2
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	// The password goes to the companion through the socket only.
	if err := json.NewEncoder(c).Encode(req); err != nil { //nolint:gosec // G117, see above.
		fmt.Fprintln(stdout, "libreds-dc:", err)
		return 2
	}
	var ans radiusAnswer
	if err := json.NewDecoder(bufio.NewReader(c)).Decode(&ans); err != nil {
		fmt.Fprintln(stdout, "libreds-dc:", err)
		return 2
	}
	if !ans.OK {
		// authz output would be read as attributes.
		if req.Mode != "authz" {
			fmt.Fprintln(stdout, ans.Message)
		}
		return 1
	}
	switch req.Mode {
	case "mschap":
		fmt.Fprintf(stdout, "NT_KEY: %s\n", strings.ToUpper(ans.NTKey))
	case "authz":
		if len(ans.Reply) > 0 {
			fmt.Fprintln(stdout, strings.Join(ans.Reply, ", "))
		}
	}
	return 0
}

// unquoteRADIUS reads an attribute value rlm_exec put in the environment:
// quoted, with C-like escapes for quotes, backslashes and control or
// non-ASCII bytes.
func unquoteRADIUS(s string) string {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return s
	}
	s = s[1 : len(s)-1]
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 == len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch e := s[i]; {
		case e == 'n':
			b.WriteByte('\n')
		case e == 'r':
			b.WriteByte('\r')
		case e == 't':
			b.WriteByte('\t')
		case e >= '0' && e <= '7' && i+2 < len(s):
			if n, err := strconv.ParseUint(s[i:i+3], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
			} else {
				b.WriteByte(e)
			}
		default:
			b.WriteByte(e)
		}
	}
	return b.String()
}
