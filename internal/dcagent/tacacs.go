package dcagent

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	tq "github.com/facebookincubator/tacquito"

	"github.com/dpnac/libreds/internal/dcproto"
)

// TACACS+ (RFC 8907) for the administrators of network devices: the
// companion serves it itself on TCP 49 (tacquito), checks passwords with
// Samba (ntlm_auth, as RADIUS does) and authorizes the privilege level and
// the commands from the console's rules.

// tacacsMaxEvents are kept until the console takes them.
const tacacsMaxEvents = 1000

type tacacsRuntime struct {
	mu      sync.Mutex
	policy  *dcproto.TACACS
	netbios string
	events  []dcproto.TACACSEvent
	err     string
	loaded  bool
	// cancel stops the server; done is closed once it has stopped.
	cancel context.CancelFunc
	done   chan struct{}
	addr   net.Addr
	// warned is when an unknown peer was last logged (once an hour).
	warned map[netip.Addr]time.Time
}

// tacacsSaved is what tacacs.json keeps across restarts, so that devices
// are answered while the console is unreachable.
type tacacsSaved struct {
	NetBIOS string          `json:"netbios"`
	Policy  *dcproto.TACACS `json:"policy"`
}

func (a *Agent) tacacsSavedPath() string { return filepath.Join(a.Paths.StateDir, "tacacs.json") }

func (a *Agent) loadTACACS() {
	t := &a.tacacs
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.loaded {
		return
	}
	t.loaded = true
	data, err := os.ReadFile(a.tacacsSavedPath())
	if err != nil {
		return
	}
	var s tacacsSaved
	if json.Unmarshal(data, &s) == nil && s.Policy != nil {
		t.policy, t.netbios = s.Policy, s.NetBIOS
	}
}

func (a *Agent) setTACACSPolicy(p *dcproto.TACACS, netbios string) error {
	a.loadTACACS()
	t := &a.tacacs
	t.mu.Lock()
	same := p != nil && t.policy != nil && t.policy.Revision == p.Revision && t.netbios == netbios
	t.policy, t.netbios = p, netbios
	t.mu.Unlock()
	if p == nil {
		if err := os.Remove(a.tacacsSavedPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("TACACS+ : %w", err)
		}
		return nil
	}
	if same {
		return nil
	}
	// The shared secrets are in it: root only.
	data, err := json.Marshal(tacacsSaved{NetBIOS: netbios, Policy: p})
	if err != nil {
		return fmt.Errorf("TACACS+ : %w", err)
	}
	return writeFile(a.tacacsSavedPath(), data, 0o600)
}

func (a *Agent) currentTACACS() (*dcproto.TACACS, string) {
	a.loadTACACS()
	a.tacacs.mu.Lock()
	defer a.tacacs.mu.Unlock()
	return a.tacacs.policy, a.tacacs.netbios
}

func (a *Agent) setTACACSError(err error) {
	a.tacacs.mu.Lock()
	defer a.tacacs.mu.Unlock()
	a.tacacs.err = ""
	if err != nil {
		a.tacacs.err = err.Error()
	}
}

func (a *Agent) recordTACACS(e dcproto.TACACSEvent) {
	if e.At.IsZero() {
		e.At = a.clock()
	}
	a.tacacs.mu.Lock()
	defer a.tacacs.mu.Unlock()
	a.tacacs.events = append(a.tacacs.events, e)
	if n := len(a.tacacs.events); n > tacacsMaxEvents {
		a.tacacs.events = slices.Delete(a.tacacs.events, 0, n-tacacsMaxEvents)
	}
}

// ackTACACSEvents forgets the first n events (sent to the console).
func (a *Agent) ackTACACSEvents(n int) {
	a.tacacs.mu.Lock()
	defer a.tacacs.mu.Unlock()
	n = min(n, len(a.tacacs.events))
	a.tacacs.events = slices.Delete(a.tacacs.events, 0, n)
}

// tacacsReport is the server's state for the console.
func (a *Agent) tacacsReport() *dcproto.TACACSReport {
	a.loadTACACS()
	a.tacacs.mu.Lock()
	defer a.tacacs.mu.Unlock()
	rep := &dcproto.TACACSReport{Running: a.tacacs.cancel != nil, Error: a.tacacs.err, Events: slices.Clone(a.tacacs.events)}
	if a.tacacs.policy != nil {
		rep.Revision = a.tacacs.policy.Revision
	}
	return rep
}

// applyTACACS keeps the server running while the console's policy has
// TACACS+ on, and stops it otherwise. The policy is read at each request:
// a change needs no restart.
func (a *Agent) applyTACACS(ctx context.Context, p *dcproto.TACACS, netbios string) error {
	if p != nil && !validNetBIOS(netbios) {
		err := fmt.Errorf("TACACS+ : nom NetBIOS non pris en charge : %q", netbios)
		a.setTACACSError(err)
		return err
	}
	if err := a.setTACACSPolicy(p, netbios); err != nil {
		a.setTACACSError(err)
		return err
	}
	if p == nil {
		a.stopTACACS()
		a.setTACACSError(nil)
		return nil
	}
	err := a.ensureNTLMAuth(ctx)
	if err == nil {
		err = a.startTACACS()
	}
	if err != nil {
		err = fmt.Errorf("TACACS+ : %w", err)
	}
	a.setTACACSError(err)
	return err
}

// resumeTACACS starts the server from the saved policy after a restart,
// before the console answers.
func (a *Agent) resumeTACACS() {
	if p, _ := a.currentTACACS(); p == nil {
		return
	}
	err := a.startTACACS()
	if err != nil {
		err = fmt.Errorf("TACACS+ : %w", err)
		a.Log.Error("TACACS+ server not started", "err", err)
	}
	a.setTACACSError(err)
}

func (a *Agent) startTACACS() error {
	t := &a.tacacs
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cancel != nil {
		return nil
	}
	addr := a.tacacsAddr
	if addr == "" {
		addr = ":" + strconv.Itoa(dcproto.TACACSPort)
	}
	ctx, cancel := context.WithCancel(a.baseContext())
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		cancel()
		return fmt.Errorf("écoute sur %s : %w", addr, err)
	}
	done := make(chan struct{})
	t.cancel, t.done, t.addr = cancel, done, ln.Addr()
	srv := tq.NewServer(tacacsLogger{log: a}, tacacsSecrets{a: a})
	tl := &tacacsListener{TCPListener: ln.(*net.TCPListener), conns: map[net.Conn]struct{}{}}
	go func() {
		defer close(done)
		if err := srv.Serve(ctx, tl); err != nil {
			a.Log.Error("TACACS+ server stopped", "err", err)
		}
		t.mu.Lock()
		if t.done == done {
			t.cancel, t.done, t.addr = nil, nil, nil
		}
		t.mu.Unlock()
		cancel()
	}()
	// The listener and the connections close with the context, not after
	// the next accept or read deadline (10 and 15 s).
	go func() {
		<-ctx.Done()
		tl.closeAll()
	}()
	a.Log.Info("TACACS+ server listening", "addr", ln.Addr().String())
	return nil
}

func (a *Agent) stopTACACS() {
	t := &a.tacacs
	t.mu.Lock()
	cancel, done := t.cancel, t.done
	t.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
	}
	t.mu.Lock()
	if t.done == done {
		t.cancel, t.done, t.addr = nil, nil, nil
	}
	t.mu.Unlock()
	a.Log.Info("TACACS+ server stopped")
}

// tacacsListener keeps the open connections, closed when the server
// stops.
type tacacsListener struct {
	*net.TCPListener
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

func (l *tacacsListener) Accept() (net.Conn, error) {
	c, err := l.TCPListener.Accept()
	if err != nil {
		// Still a *net.OpError for tacquito (errors.As): deadlines are
		// temporary.
		return nil, fmt.Errorf("TACACS+ accept: %w", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		_ = c.Close()
		return nil, net.ErrClosed
	}
	tc := &tacacsConn{Conn: c, l: l}
	l.conns[tc] = struct{}{}
	return tc, nil
}

func (l *tacacsListener) closeAll() {
	l.mu.Lock()
	l.closed = true
	conns := l.conns
	l.conns = map[net.Conn]struct{}{}
	l.mu.Unlock()
	_ = l.Close()
	for c := range conns {
		_ = c.(*tacacsConn).Conn.Close()
	}
}

type tacacsConn struct {
	net.Conn
	l    *tacacsListener
	once sync.Once
}

func (c *tacacsConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.l.mu.Lock()
		delete(c.l.conns, c)
		c.l.mu.Unlock()
	})
	if err != nil {
		return fmt.Errorf("TACACS+ close: %w", err)
	}
	return nil
}

// tacacsListenAddr is where the server listens (tests).
func (a *Agent) tacacsListenAddr() net.Addr {
	a.tacacs.mu.Lock()
	defer a.tacacs.mu.Unlock()
	return a.tacacs.addr
}

// ------------------------------------------------------------- devices

// tacacsSecrets maps a connection to its device: the most specific
// address or network holding the peer. Unknown peers are dropped.
type tacacsSecrets struct{ a *Agent }

func (s tacacsSecrets) Get(_ context.Context, remote net.Addr) ([]byte, tq.Handler, error) {
	p, netbios := s.a.currentTACACS()
	if p == nil {
		return nil, nil, errors.New("TACACS+ disabled")
	}
	var ip netip.Addr
	if tcp, ok := remote.(*net.TCPAddr); ok {
		ip, _ = netip.AddrFromSlice(tcp.IP)
	} else if ap, err := netip.ParseAddrPort(remote.String()); err == nil {
		ip = ap.Addr()
	}
	ip = ip.Unmap()
	dev, ok := tacacsDevice(p, ip)
	if !ok {
		s.a.warnUnknownTACACS(ip)
		return nil, nil, fmt.Errorf("unknown TACACS+ client %s", remote)
	}
	return []byte(dev.Secret), &tacacsHandler{a: s.a, device: dev.ID, netbios: netbios}, nil
}

// warnUnknownTACACS logs a connection from an address no device has, at
// most once an hour per address.
func (a *Agent) warnUnknownTACACS(ip netip.Addr) {
	now := a.clock()
	t := &a.tacacs
	t.mu.Lock()
	if t.warned == nil || len(t.warned) > 1000 {
		t.warned = map[netip.Addr]time.Time{}
	}
	last, seen := t.warned[ip]
	logIt := !seen || now.Sub(last) > time.Hour
	if logIt {
		t.warned[ip] = now
	}
	t.mu.Unlock()
	if logIt {
		a.Log.Warn("TACACS+ connection from an address no device has: declare the device in the console", "addr", ip.String())
	}
}

func tacacsDevice(p *dcproto.TACACS, ip netip.Addr) (dcproto.TACACSDevice, bool) {
	if !ip.IsValid() {
		return dcproto.TACACSDevice{}, false
	}
	best, bits := -1, -1
	for i, d := range p.Devices {
		pref, err := netip.ParsePrefix(d.Address)
		if err != nil {
			a, aerr := netip.ParseAddr(d.Address)
			if aerr != nil {
				continue
			}
			pref = netip.PrefixFrom(a, a.BitLen())
		}
		if d.Secret != "" && pref.Contains(ip) && pref.Bits() > bits {
			best, bits = i, pref.Bits()
		}
	}
	if best < 0 {
		return dcproto.TACACSDevice{}, false
	}
	return p.Devices[best], true
}

// tacacsRule is the first rule giving user access to device.
func tacacsRule(p *dcproto.TACACS, device, user string) (dcproto.TACACSRule, bool) {
	if user == "" {
		return dcproto.TACACSRule{}, false
	}
	for _, r := range p.Rules {
		if len(r.Devices) > 0 && !slices.Contains(r.Devices, device) {
			continue
		}
		if slices.Contains(r.Members, user) {
			return r, true
		}
	}
	return dcproto.TACACSRule{}, false
}

// ------------------------------------------------------------- handler

type tacacsHandler struct {
	a       *Agent
	device  string
	netbios string
}

// Handle answers one request; ASCII logins continue in tacacsASCII.
func (h *tacacsHandler) Handle(resp tq.Response, req tq.Request) {
	// Without TLS, the body must be obfuscated with the device's secret:
	// a clear packet would bypass it.
	if req.Header.Flags.Has(tq.UnencryptedFlag) {
		h.a.Log.Warn("TACACS+ unencrypted packet refused", "device", h.device)
		h.refuse(resp, req.Header.Type)
		return
	}
	switch req.Header.Type {
	case tq.Authenticate:
		h.authenticate(resp, req)
	case tq.Authorize:
		h.authorize(resp, req)
	case tq.Accounting:
		h.account(resp, req)
	default:
		h.refuse(resp, req.Header.Type)
	}
}

func (h *tacacsHandler) refuse(resp tq.Response, t tq.HeaderType) {
	switch t {
	case tq.Authenticate:
		_, _ = resp.Reply(tq.NewAuthenReply(tq.SetAuthenReplyStatus(tq.AuthenStatusError), tq.SetAuthenReplyServerMsg("request refused")))
	case tq.Authorize:
		_, _ = resp.Reply(tq.NewAuthorReply(tq.SetAuthorReplyStatus(tq.AuthorStatusError), tq.SetAuthorReplyServerMsg("request refused")))
	case tq.Accounting:
		_, _ = resp.Reply(tq.NewAcctReply(tq.SetAcctReplyStatus(tq.AcctReplyStatusError), tq.SetAcctReplyServerMsg("request refused")))
	}
}

// tacacsLogin is a login in progress (ASCII asks for the name and the
// password in turn).
type tacacsLogin struct {
	h       *tacacsHandler
	enable  bool
	priv    int
	remote  string
	user    string
	asked   string // "user" or "pass": what the last reply asked for
	rounds  int
	timeout time.Time
}

func (h *tacacsHandler) authenticate(resp tq.Response, req tq.Request) {
	var start tq.AuthenStart
	if err := tq.Unmarshal(req.Body, &start); err != nil {
		h.authenReply(resp, tq.AuthenStatusError, "invalid request")
		return
	}
	l := &tacacsLogin{h: h, enable: start.Service == tq.AuthenServiceEnable, priv: int(start.PrivLvl), remote: clipText(string(start.RemAddr), 128),
		user: string(start.User), timeout: h.a.clock().Add(2 * time.Minute)}
	if start.Action != tq.AuthenActionLogin {
		h.a.recordTACACS(dcproto.TACACSEvent{Device: h.device, User: clipText(normalizeRADIUSUser(l.user), 256), Remote: l.remote,
			Kind: dcproto.TACACSLogin, Result: dcproto.RADIUSReject, Reason: dcproto.ReasonUnsupported})
		h.authenReply(resp, tq.AuthenStatusFail, "only logins are supported")
		return
	}
	switch start.Type {
	case tq.AuthenTypePAP:
		l.finish(resp, req.Context, string(start.Data))
	case tq.AuthenTypeASCII:
		if l.user == "" {
			l.ask(resp, "user", "Username: ")
			return
		}
		l.ask(resp, "pass", "Password: ")
	default:
		h.a.recordTACACS(dcproto.TACACSEvent{Device: h.device, User: clipText(normalizeRADIUSUser(l.user), 256), Remote: l.remote,
			Kind: dcproto.TACACSLogin, Result: dcproto.RADIUSReject, Reason: dcproto.ReasonUnsupported})
		h.authenReply(resp, tq.AuthenStatusFail, "use PAP or ASCII")
	}
}

func (l *tacacsLogin) ask(resp tq.Response, what, prompt string) {
	l.asked = what
	l.rounds++
	opts := []tq.AuthenReplyOption{tq.SetAuthenReplyServerMsg(prompt)}
	status := tq.AuthenStatusGetUser
	if what == "pass" {
		status = tq.AuthenStatusGetPass
		opts = append(opts, tq.SetAuthenReplyFlag(tq.AuthenReplyFlagNoEcho))
	}
	resp.Next(tq.HandlerFunc(l.next))
	_, _ = resp.Reply(tq.NewAuthenReply(append([]tq.AuthenReplyOption{tq.SetAuthenReplyStatus(status)}, opts...)...))
}

// next reads the CONTINUE answering ask.
func (l *tacacsLogin) next(resp tq.Response, req tq.Request) {
	if req.Header.Flags.Has(tq.UnencryptedFlag) || req.Header.Type != tq.Authenticate {
		l.h.refuse(resp, req.Header.Type)
		return
	}
	var c tq.AuthenContinue
	if err := tq.Unmarshal(req.Body, &c); err != nil {
		l.h.authenReply(resp, tq.AuthenStatusError, "invalid request")
		return
	}
	if c.Flags.Has(tq.AuthenContinueFlagAbort) {
		l.h.authenReply(resp, tq.AuthenStatusFail, "aborted")
		return
	}
	if l.h.a.clock().After(l.timeout) || l.rounds > 4 {
		l.h.authenReply(resp, tq.AuthenStatusFail, "too slow")
		return
	}
	msg := string(c.UserMessage)
	if l.asked == "user" {
		l.user = msg
		if strings.TrimSpace(msg) == "" {
			l.ask(resp, "user", "Username: ")
			return
		}
		l.ask(resp, "pass", "Password: ")
		return
	}
	l.finish(resp, req.Context, msg)
}

// finish checks the password and the rule.
func (l *tacacsLogin) finish(resp tq.Response, ctx context.Context, password string) {
	h := l.h
	p, _ := h.a.currentTACACS()
	user := normalizeRADIUSUser(l.user)
	ev := dcproto.TACACSEvent{Device: h.device, User: clipText(user, 256), Remote: l.remote, Kind: dcproto.TACACSLogin, Result: dcproto.RADIUSReject}
	if user == "" {
		ev.User = clipText(l.user, 256)
	}
	if p == nil {
		h.authenReply(resp, tq.AuthenStatusFail, "TACACS+ disabled")
		return
	}
	if user == "" || password == "" || len(password) > 256 {
		ev.Reason = dcproto.ReasonUnknown
		if user != "" {
			ev.Reason = dcproto.ReasonPassword
		}
		h.a.recordTACACS(ev)
		h.authenReply(resp, tq.AuthenStatusFail, "Authentication failed")
		return
	}
	challenge := make([]byte, 8)
	_, _ = rand.Read(challenge)
	_, reason, err := h.a.ntlmCheck(ctx, h.netbios, user, challenge, ntResponse(password, challenge))
	if err != nil {
		h.a.Log.Warn("TACACS+: ntlm_auth failed", "user", user, "err", err)
		ev.Reason = dcproto.ReasonError
		h.a.recordTACACS(ev)
		h.authenReply(resp, tq.AuthenStatusError, "Authentication unavailable")
		return
	}
	if reason != "" {
		ev.Reason = reason
		h.a.recordTACACS(ev)
		h.authenReply(resp, tq.AuthenStatusFail, "Authentication failed")
		return
	}
	rule, ok := tacacsRule(p, h.device, user)
	switch {
	case !ok:
		ev.Reason = dcproto.ReasonNoRule
	case l.enable && l.priv > rule.Privilege:
		// enable to a level above the rule's.
		ev.Reason, ev.Rule, ev.Privilege = dcproto.ReasonNoRule, rule.Name, l.priv
	default:
		ev.Result, ev.Rule, ev.Privilege = dcproto.RADIUSAccept, rule.Name, rule.Privilege
		h.a.recordTACACS(ev)
		h.authenReply(resp, tq.AuthenStatusPass, "")
		return
	}
	h.a.recordTACACS(ev)
	h.authenReply(resp, tq.AuthenStatusFail, "Access denied")
}

func (h *tacacsHandler) authenReply(resp tq.Response, status tq.AuthenStatus, msg string) {
	opts := []tq.AuthenReplyOption{tq.SetAuthenReplyStatus(status)}
	if msg != "" {
		opts = append(opts, tq.SetAuthenReplyServerMsg(msg))
	}
	_, _ = resp.Reply(tq.NewAuthenReply(opts...))
}

// tacacsArgs splits the attribute-value pairs of a request.
func tacacsArgs(args tq.Args) (service, command string, values map[string]string) {
	values = map[string]string{}
	var words []string
	for _, arg := range args {
		k, _, v := arg.ASV()
		switch k {
		case "service":
			service = v
		case "cmd":
			if v != "" {
				words = append(words, v)
			}
		case "cmd-arg":
			if v != "<cr>" && v != "" {
				words = append(words, v)
			}
		default:
			if _, ok := values[k]; !ok {
				values[k] = v
			}
		}
	}
	return service, strings.Join(words, " "), values
}

func (h *tacacsHandler) authorize(resp tq.Response, req tq.Request) {
	var r tq.AuthorRequest
	if err := tq.Unmarshal(req.Body, &r); err != nil {
		_, _ = resp.Reply(tq.NewAuthorReply(tq.SetAuthorReplyStatus(tq.AuthorStatusError), tq.SetAuthorReplyServerMsg("invalid request")))
		return
	}
	p, _ := h.a.currentTACACS()
	user := normalizeRADIUSUser(string(r.User))
	service, command, _ := tacacsArgs(r.Args)
	isCommand := slices.ContainsFunc(r.Args, func(a tq.Arg) bool { k, _, _ := a.ASV(); return k == "cmd" }) && command != ""
	ev := dcproto.TACACSEvent{Device: h.device, User: clipText(user, 256), Remote: clipText(string(r.RemAddr), 128),
		Kind: dcproto.TACACSCommand, Result: dcproto.RADIUSReject, Command: clipText(command, 1024), Privilege: int(r.PrivLvl)}
	if !isCommand {
		ev.Kind = dcproto.TACACSLogin
	}
	if user == "" {
		ev.User = clipText(string(r.User), 256)
	}
	fail := func(reason, msg string) {
		ev.Reason = reason
		h.a.recordTACACS(ev)
		_, _ = resp.Reply(tq.NewAuthorReply(tq.SetAuthorReplyStatus(tq.AuthorStatusFail), tq.SetAuthorReplyServerMsg(msg)))
	}
	if p == nil {
		fail(dcproto.ReasonError, "TACACS+ disabled")
		return
	}
	if service != "shell" {
		fail(dcproto.ReasonUnsupported, "only the shell service is authorized")
		return
	}
	rule, ok := tacacsRule(p, h.device, user)
	if !ok {
		fail(dcproto.ReasonNoRule, "Access denied")
		return
	}
	ev.Rule = rule.Name
	if !isCommand {
		// Shell start: the rule's privilege level (nothing recorded, the
		// login was).
		_, _ = resp.Reply(tq.NewAuthorReply(tq.SetAuthorReplyStatus(tq.AuthorStatusPassAdd),
			tq.SetAuthorReplyArgs("priv-lvl="+strconv.Itoa(rule.Privilege))))
		return
	}
	if int(r.PrivLvl) > rule.Privilege || !dcproto.TACACSCommandAllowed(rule.Allow, rule.Deny, command) {
		fail(dcproto.ReasonCommand, "Command not allowed")
		return
	}
	ev.Result = dcproto.RADIUSAccept
	h.a.recordTACACS(ev)
	_, _ = resp.Reply(tq.NewAuthorReply(tq.SetAuthorReplyStatus(tq.AuthorStatusPassAdd)))
}

func (h *tacacsHandler) account(resp tq.Response, req tq.Request) {
	var r tq.AcctRequest
	if err := tq.Unmarshal(req.Body, &r); err != nil {
		_, _ = resp.Reply(tq.NewAcctReply(tq.SetAcctReplyStatus(tq.AcctReplyStatusError), tq.SetAcctReplyServerMsg("invalid request")))
		return
	}
	user := normalizeRADIUSUser(string(r.User))
	_, command, _ := tacacsArgs(r.Args)
	ev := dcproto.TACACSEvent{Device: h.device, User: clipText(user, 256), Remote: clipText(string(r.RemAddr), 128),
		Kind: dcproto.TACACSAccounting, Result: dcproto.TACACSUpdate, Command: clipText(command, 1024), Privilege: int(r.PrivLvl)}
	if user == "" {
		ev.User = clipText(string(r.User), 256)
	}
	switch {
	case r.Flags.Has(tq.AcctFlagStart):
		ev.Result = dcproto.TACACSStart
	case r.Flags.Has(tq.AcctFlagStop):
		ev.Result = dcproto.TACACSStop
	}
	h.a.recordTACACS(ev)
	_, _ = resp.Reply(tq.NewAcctReply(tq.SetAcctReplyStatus(tq.AcctReplyStatusSuccess)))
}

// ------------------------------------------------------------- logging

// tacacsLogger sends tacquito's messages to the companion's log; its
// records (which can hold passwords) are dropped.
type tacacsLogger struct{ log *Agent }

func (l tacacsLogger) Infof(_ context.Context, format string, args ...any) {
	l.log.Log.Debug("TACACS+: " + fmt.Sprintf(format, args...))
}

func (l tacacsLogger) Errorf(_ context.Context, format string, args ...any) {
	l.log.Log.Debug("TACACS+: " + fmt.Sprintf(format, args...))
}

func (l tacacsLogger) Debugf(_ context.Context, format string, args ...any) {
	l.log.Log.Debug("TACACS+: " + fmt.Sprintf(format, args...))
}

func (tacacsLogger) Record(context.Context, map[string]string, ...string) {}
