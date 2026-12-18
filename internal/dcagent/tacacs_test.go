package dcagent

import (
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	tq "github.com/facebookincubator/tacquito"

	"github.com/dpnac/libreds/internal/dcproto"
)

const tacacsSecret = "Secret-Fictif-Tacacs-1"

func tacacsPolicy() *dcproto.TACACS {
	return &dcproto.TACACS{Revision: "r1", Domain: "entreprise.lan",
		Devices: []dcproto.TACACSDevice{
			{ID: "dev-net", Name: "Réseau local", Address: "127.0.0.0/8", Secret: "Autre-Secret-Fictif-2"},
			{ID: "dev-1", Name: "Commutateur cœur", Address: "127.0.0.1", Secret: tacacsSecret},
		},
		Rules: []dcproto.TACACSRule{
			{Name: "Admins cœur", Devices: []string{"dev-1"}, Members: []string{"hugo.roux"}, Privilege: 15},
			{Name: "Lecture", Members: []string{"claire.bernard", "emma.moreau"}, Privilege: 1, Allow: []string{"show", "ping"}, Deny: []string{"show running*"}},
		}}
}

// tacacsAgent starts the TACACS+ server on a free loopback port.
func tacacsAgent(t *testing.T) (*Agent, string) {
	t.Helper()
	a, _ := testAgent(t, "dc1", "ENTREPRISE.LAN")
	a.tacacsAddr = "127.0.0.1:0"
	var inputs []string
	a.ntlmAuth = fakeNTLM(t, &inputs)
	must(t, a.applyTACACS(t.Context(), tacacsPolicy(), "ENTREPRISE"))
	t.Cleanup(a.stopTACACS)
	addr := a.tacacsListenAddr()
	if addr == nil {
		t.Fatal("TACACS+ server not listening")
	}
	return a, addr.String()
}

type tacacsSession struct {
	t   *testing.T
	c   *tq.Client
	hdr *tq.Header
}

func newTACACSSession(t *testing.T, addr, secret string, typ tq.HeaderType, flags tq.HeaderFlag) *tacacsSession {
	t.Helper()
	c, err := tq.NewClient(tq.SetClientDialer("tcp", addr, []byte(secret)))
	must(t, err)
	t.Cleanup(func() { _ = c.Close() })
	h := tq.NewHeader(tq.SetHeaderVersion(tq.Version{MajorVersion: tq.MajorVersion, MinorVersion: tq.MinorVersionOne}),
		tq.SetHeaderType(typ), tq.SetHeaderRandomSessionID(), tq.SetHeaderFlag(flags))
	if typ == tq.Authenticate {
		h.Version.MinorVersion = tq.MinorVersionOne
	}
	return &tacacsSession{t: t, c: c, hdr: h}
}

func (s *tacacsSession) send(body tq.EncoderDecoder, reply tq.EncoderDecoder) error {
	s.t.Helper()
	s.hdr.SeqNo++
	if s.hdr.SeqNo > 1 {
		s.hdr.SeqNo++ // the server's reply took one
	}
	hdr := *s.hdr
	p, err := s.c.Send(tq.NewPacket(tq.SetPacketHeader(&hdr), tq.SetPacketBodyUnsafe(body)))
	if err != nil {
		return err
	}
	return tq.Unmarshal(p.Body, reply)
}

func pap(t *testing.T, addr, secret, user, password string) tq.AuthenReply {
	t.Helper()
	s := newTACACSSession(t, addr, secret, tq.Authenticate, 0)
	s.hdr.Version.MinorVersion = tq.MinorVersionOne
	var r tq.AuthenReply
	must(t, s.send(tq.NewAuthenStart(tq.SetAuthenStartAction(tq.AuthenActionLogin), tq.SetAuthenStartPrivLvl(1), tq.SetAuthenStartType(tq.AuthenTypePAP),
		tq.SetAuthenStartService(tq.AuthenServiceLogin), tq.SetAuthenStartUser(tq.AuthenUser(user)), tq.SetAuthenStartPort("tty1"),
		tq.SetAuthenStartRemAddr("192.0.2.10"), tq.SetAuthenStartData(tq.AuthenData(password))), &r))
	return r
}

func author(t *testing.T, addr, user string, priv int, args ...string) tq.AuthorReply {
	t.Helper()
	s := newTACACSSession(t, addr, tacacsSecret, tq.Authorize, 0)
	s.hdr.Version.MinorVersion = tq.MinorVersionDefault
	var targs tq.Args
	for _, a := range args {
		targs = append(targs, tq.Arg(a))
	}
	var r tq.AuthorReply
	must(t, s.send(tq.NewAuthorRequest(tq.SetAuthorRequestMethod(tq.AuthenMethodTacacsPlus), tq.SetAuthorRequestPrivLvl(tq.PrivLvl(priv)),
		tq.SetAuthorRequestType(tq.AuthenTypeASCII), tq.SetAuthorRequestService(tq.AuthenServiceLogin), tq.SetAuthorRequestUser(tq.AuthenUser(user)),
		tq.SetAuthorRequestPort("tty1"), tq.SetAuthorRequestRemAddr("192.0.2.10"), tq.SetAuthorRequestArgs(targs)), &r))
	return r
}

func lastTACACS(a *Agent) dcproto.TACACSEvent {
	rep := a.tacacsReport()
	if len(rep.Events) == 0 {
		return dcproto.TACACSEvent{}
	}
	return rep.Events[len(rep.Events)-1]
}

func TestTACACSAuthenticate(t *testing.T) {
	a, addr := tacacsAgent(t)

	r := pap(t, addr, tacacsSecret, "ENTREPRISE\\Hugo.Roux", "Fictif-Passw0rd!")
	if r.Status != tq.AuthenStatusPass {
		t.Fatalf("PAP hugo.roux: %v %q", r.Status, r.ServerMsg)
	}
	if e := lastTACACS(a); e.Device != "dev-1" || e.User != "hugo.roux" || e.Kind != dcproto.TACACSLogin || e.Result != dcproto.RADIUSAccept ||
		e.Rule != "Admins cœur" || e.Privilege != 15 || e.Remote != "192.0.2.10" {
		t.Fatalf("event: %+v", e)
	}
	for _, c := range []struct{ user, password, reason string }{
		{"hugo.roux", "mauvais", dcproto.ReasonPassword},
		{"louis.petit", "Fictif-Passw0rd!", dcproto.ReasonNoRule}, // right password, no rule
		{"emma.moreau", "Fictif-Passw0rd!", dcproto.ReasonDisabled},
		{"inconnu", "Fictif-Passw0rd!", dcproto.ReasonUnknown},
		{"hugo.roux", "", dcproto.ReasonPassword},
	} {
		if r := pap(t, addr, tacacsSecret, c.user, c.password); r.Status != tq.AuthenStatusFail {
			t.Fatalf("PAP %s: %v", c.user, r.Status)
		}
		if e := lastTACACS(a); e.Result != dcproto.RADIUSReject || e.Reason != c.reason {
			t.Fatalf("PAP %s: event %+v, want %s", c.user, e, c.reason)
		}
	}
	// The password never reaches the events.
	for _, e := range a.tacacsReport().Events {
		if strings.Contains(e.User+e.Command+e.Remote, "Passw0rd") {
			t.Fatalf("password in an event: %+v", e)
		}
	}

	// A wrong secret: the body cannot be read, nothing is accepted.
	s := newTACACSSession(t, addr, "Mauvais-Secret", tq.Authenticate, 0)
	s.hdr.Version.MinorVersion = tq.MinorVersionOne
	var bad tq.AuthenReply
	if err := s.send(tq.NewAuthenStart(tq.SetAuthenStartAction(tq.AuthenActionLogin), tq.SetAuthenStartPrivLvl(1), tq.SetAuthenStartType(tq.AuthenTypePAP),
		tq.SetAuthenStartService(tq.AuthenServiceLogin), tq.SetAuthenStartUser("hugo.roux"), tq.SetAuthenStartData("Fictif-Passw0rd!")), &bad); err == nil && bad.Status == tq.AuthenStatusPass {
		t.Fatal("wrong secret accepted")
	}

	// Unencrypted packets are refused.
	s = newTACACSSession(t, addr, tacacsSecret, tq.Authenticate, tq.UnencryptedFlag)
	s.hdr.Version.MinorVersion = tq.MinorVersionOne
	var clear tq.AuthenReply
	if err := s.send(tq.NewAuthenStart(tq.SetAuthenStartAction(tq.AuthenActionLogin), tq.SetAuthenStartPrivLvl(1), tq.SetAuthenStartType(tq.AuthenTypePAP),
		tq.SetAuthenStartService(tq.AuthenServiceLogin), tq.SetAuthenStartUser("hugo.roux"), tq.SetAuthenStartData("Fictif-Passw0rd!")), &clear); err == nil && clear.Status == tq.AuthenStatusPass {
		t.Fatal("unencrypted packet accepted")
	}

	// ASCII: the server asks for the name, then the password (not echoed).
	s = newTACACSSession(t, addr, tacacsSecret, tq.Authenticate, 0)
	s.hdr.Version.MinorVersion = tq.MinorVersionDefault
	var step tq.AuthenReply
	must(t, s.send(tq.NewAuthenStart(tq.SetAuthenStartAction(tq.AuthenActionLogin), tq.SetAuthenStartPrivLvl(1), tq.SetAuthenStartType(tq.AuthenTypeASCII),
		tq.SetAuthenStartService(tq.AuthenServiceLogin), tq.SetAuthenStartPort("vty0"), tq.SetAuthenStartRemAddr("192.0.2.11")), &step))
	if step.Status != tq.AuthenStatusGetUser {
		t.Fatalf("ASCII start: %v", step.Status)
	}
	must(t, s.send(tq.NewAuthenContinue(tq.SetAuthenContinueUserMessage("claire.bernard")), &step))
	if step.Status != tq.AuthenStatusGetPass || !step.Flags.Has(tq.AuthenReplyFlagNoEcho) {
		t.Fatalf("ASCII user: %v %v", step.Status, step.Flags)
	}
	must(t, s.send(tq.NewAuthenContinue(tq.SetAuthenContinueUserMessage("Fictif-Passw0rd!")), &step))
	if step.Status != tq.AuthenStatusPass {
		t.Fatalf("ASCII password: %v %q", step.Status, step.ServerMsg)
	}
	if e := lastTACACS(a); e.User != "claire.bernard" || e.Rule != "Lecture" || e.Privilege != 1 || e.Remote != "192.0.2.11" {
		t.Fatalf("ASCII event: %+v", e)
	}
	// Abort.
	s = newTACACSSession(t, addr, tacacsSecret, tq.Authenticate, 0)
	s.hdr.Version.MinorVersion = tq.MinorVersionDefault
	must(t, s.send(tq.NewAuthenStart(tq.SetAuthenStartAction(tq.AuthenActionLogin), tq.SetAuthenStartPrivLvl(1), tq.SetAuthenStartType(tq.AuthenTypeASCII),
		tq.SetAuthenStartService(tq.AuthenServiceLogin), tq.SetAuthenStartUser("claire.bernard")), &step))
	if step.Status != tq.AuthenStatusGetPass {
		t.Fatalf("ASCII with user: %v", step.Status)
	}
	must(t, s.send(tq.NewAuthenContinue(tq.SetAuthenContinueFlag(tq.AuthenContinueFlagAbort)), &step))
	if step.Status != tq.AuthenStatusFail {
		t.Fatalf("abort: %v", step.Status)
	}

	// enable 15 for an account whose rule stops at 1.
	s = newTACACSSession(t, addr, tacacsSecret, tq.Authenticate, 0)
	s.hdr.Version.MinorVersion = tq.MinorVersionOne
	must(t, s.send(tq.NewAuthenStart(tq.SetAuthenStartAction(tq.AuthenActionLogin), tq.SetAuthenStartPrivLvl(15), tq.SetAuthenStartType(tq.AuthenTypePAP),
		tq.SetAuthenStartService(tq.AuthenServiceEnable), tq.SetAuthenStartUser("claire.bernard"), tq.SetAuthenStartData("Fictif-Passw0rd!")), &step))
	if step.Status != tq.AuthenStatusFail {
		t.Fatalf("enable 15: %v", step.Status)
	}
}

func TestTACACSAuthorizeAndAccounting(t *testing.T) {
	a, addr := tacacsAgent(t)
	// Shell start: the rule's privilege.
	r := author(t, addr, "claire.bernard", 1, "service=shell", "cmd=")
	if r.Status != tq.AuthorStatusPassAdd || !slices.Contains(r.Args, tq.Arg("priv-lvl=1")) {
		t.Fatalf("shell claire: %v %v", r.Status, r.Args)
	}
	if r := author(t, addr, "hugo.roux", 1, "service=shell", "cmd="); !slices.Contains(r.Args, tq.Arg("priv-lvl=15")) {
		t.Fatalf("shell hugo: %v %v", r.Status, r.Args)
	}
	if r := author(t, addr, "louis.petit", 1, "service=shell", "cmd="); r.Status != tq.AuthorStatusFail {
		t.Fatalf("shell louis: %v", r.Status)
	}
	if e := lastTACACS(a); e.Kind != dcproto.TACACSLogin || e.Reason != dcproto.ReasonNoRule {
		t.Fatalf("shell louis event: %+v", e)
	}
	if r := author(t, addr, "claire.bernard", 1, "service=ppp", "protocol=ip"); r.Status != tq.AuthorStatusFail {
		t.Fatalf("ppp: %v", r.Status)
	}
	for _, c := range []struct {
		user    string
		args    []string
		allowed bool
	}{
		{"claire.bernard", []string{"service=shell", "cmd=show", "cmd-arg=version", "cmd-arg=<cr>"}, true},
		{"claire.bernard", []string{"service=shell", "cmd=Show", "cmd-arg=Running-Config", "cmd-arg=<cr>"}, false},
		{"claire.bernard", []string{"service=shell", "cmd=configure", "cmd-arg=terminal", "cmd-arg=<cr>"}, false},
		{"hugo.roux", []string{"service=shell", "cmd=configure", "cmd-arg=terminal", "cmd-arg=<cr>"}, true},
	} {
		r := author(t, addr, c.user, 1, c.args...)
		if (r.Status == tq.AuthorStatusPassAdd) != c.allowed {
			t.Fatalf("%s %v: %v", c.user, c.args, r.Status)
		}
		e := lastTACACS(a)
		want := dcproto.RADIUSAccept
		if !c.allowed {
			want = dcproto.RADIUSReject
		}
		if e.Kind != dcproto.TACACSCommand || e.Result != want || e.Command == "" || strings.Contains(e.Command, "<cr>") {
			t.Fatalf("%s %v: event %+v", c.user, c.args, e)
		}
		if !c.allowed && e.Reason != dcproto.ReasonCommand {
			t.Fatalf("reason: %+v", e)
		}
	}
	// Above the rule's privilege level.
	if r := author(t, addr, "claire.bernard", 15, "service=shell", "cmd=show", "cmd-arg=version", "cmd-arg=<cr>"); r.Status != tq.AuthorStatusFail {
		t.Fatalf("show at 15: %v", r.Status)
	}

	// Accounting.
	s := newTACACSSession(t, addr, tacacsSecret, tq.Accounting, 0)
	s.hdr.Version.MinorVersion = tq.MinorVersionDefault
	var ar tq.AcctReply
	must(t, s.send(tq.NewAcctRequest(tq.SetAcctRequestFlag(tq.AcctFlagStop), tq.SetAcctRequestMethod(tq.AuthenMethodTacacsPlus), tq.SetAcctRequestPrivLvl(15),
		tq.SetAcctRequestType(tq.AuthenTypeASCII), tq.SetAcctRequestService(tq.AuthenServiceLogin), tq.SetAcctRequestUser("hugo.roux"),
		tq.SetAcctRequestPort("tty1"), tq.SetAcctRequestRemAddr("192.0.2.10"),
		tq.SetAcctRequestArgs(tq.Args{"task_id=7", "service=shell", "cmd=write", "cmd-arg=memory", "cmd-arg=<cr>"})), &ar))
	if ar.Status != tq.AcctReplyStatusSuccess {
		t.Fatalf("accounting: %v", ar.Status)
	}
	if e := lastTACACS(a); e.Kind != dcproto.TACACSAccounting || e.Result != dcproto.TACACSStop || e.Command != "write memory" || e.Privilege != 15 {
		t.Fatalf("accounting event: %+v", e)
	}

	// The report carries the events until the console takes them.
	rep := a.tacacsReport()
	if !rep.Running || rep.Revision != "r1" || rep.Error != "" || len(rep.Events) < 8 {
		t.Fatalf("report: %+v", rep)
	}
	a.ackTACACSEvents(len(rep.Events))
	if n := len(a.tacacsReport().Events); n != 0 {
		t.Fatalf("events after ack: %d", n)
	}
}

func TestTACACSLifecycle(t *testing.T) {
	a, addr := tacacsAgent(t)
	info, err := os.Stat(a.tacacsSavedPath())
	must(t, err)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("tacacs.json mode %v", info.Mode())
	}
	// A new policy applies without a restart.
	p := tacacsPolicy()
	p.Revision, p.Rules = "r2", p.Rules[1:]
	must(t, a.applyTACACS(t.Context(), p, "ENTREPRISE"))
	if a.tacacsListenAddr().String() != addr {
		t.Fatal("the server restarted")
	}
	if r := pap(t, addr, tacacsSecret, "hugo.roux", "Fictif-Passw0rd!"); r.Status != tq.AuthenStatusFail {
		t.Fatalf("hugo.roux without rule: %v", r.Status)
	}

	// After a restart, the saved policy is served before the console answers.
	b := &Agent{Paths: a.Paths, Log: a.Log, ctx: t.Context(), tacacsAddr: "127.0.0.1:0", ntlmAuth: a.ntlmAuth}
	b.resumeTACACS()
	t.Cleanup(b.stopTACACS)
	if b.tacacsListenAddr() == nil || !b.tacacsReport().Running || b.tacacsReport().Revision != "r2" {
		t.Fatalf("resume: %+v", b.tacacsReport())
	}
	if r := pap(t, b.tacacsListenAddr().String(), tacacsSecret, "claire.bernard", "Fictif-Passw0rd!"); r.Status != tq.AuthenStatusPass {
		t.Fatalf("after restart: %v", r.Status)
	}

	// Off: the server stops and forgets the secrets.
	must(t, a.applyTACACS(t.Context(), nil, "ENTREPRISE"))
	if a.tacacsReport().Running || a.tacacsListenAddr() != nil {
		t.Fatal("still running")
	}
	if _, err := os.Stat(a.tacacsSavedPath()); !os.IsNotExist(err) {
		t.Fatalf("tacacs.json kept: %v", err)
	}
	if c, err := net.Dial("tcp", addr); err == nil {
		_ = c.Close()
		t.Fatal("port still open")
	}
	// A bad NetBIOS name is refused.
	if err := a.applyTACACS(t.Context(), p, "ENTRE PRISE"); err == nil || a.tacacsReport().Error == "" {
		t.Fatal("bad NetBIOS name accepted")
	}
}

func TestTACACSDevice(t *testing.T) {
	p := &dcproto.TACACS{Devices: []dcproto.TACACSDevice{
		{ID: "a", Address: "192.0.2.0/24", Secret: "s"}, {ID: "b", Address: "192.0.2.10", Secret: "s"},
		{ID: "c", Address: "2001:db8::/32", Secret: "s"}, {ID: "d", Address: "198.51.100.1", Secret: ""}, {ID: "e", Address: "pas une adresse", Secret: "s"}}}
	for ip, want := range map[string]string{"192.0.2.10": "b", "192.0.2.11": "a", "2001:db8::1": "c", "198.51.100.1": "", "203.0.113.1": ""} {
		d, ok := tacacsDevice(p, netip.MustParseAddr(ip))
		if (want == "") == ok || d.ID != want {
			t.Errorf("%s: %q %v, want %q", ip, d.ID, ok, want)
		}
	}
	if _, ok := tacacsDevice(p, netip.Addr{}); ok {
		t.Error("invalid address matched")
	}
	// IPv4 peers arrive as IPv4-mapped IPv6 on a dual-stack listener.
	if _, _, err := (tacacsSecrets{a: &Agent{}}).Get(context.Background(), &net.TCPAddr{IP: net.ParseIP("192.0.2.10")}); err == nil {
		t.Error("no policy: a device was found")
	}
}
