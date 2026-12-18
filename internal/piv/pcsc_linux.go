package piv

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// A client of pcsc-lite's daemon over its Unix socket, without libpcsclite
// (no cgo): the messages are pcsc-lite's winscard_msg.h structures,
// little-endian on the platforms we build.
//
// The client offers protocol 4.4 (pcsc-lite 1.8.24 to 2.0.x and later
// daemons' backward compatibility); a daemon that wants exactly another
// 4.x (pcsc-lite 2.1 to 2.3: 4.5) answers its version, which the client
// then offers: these versions differ only by commands we do not send.

const (
	pcscMajor        = 4
	pcscMinor        = 4
	pcscMinorMax     = 6
	cmdEstablish     = 0x01
	cmdRelease       = 0x02
	cmdConnect       = 0x04
	cmdDisconnect    = 0x06
	cmdBegin         = 0x07
	cmdEnd           = 0x08
	cmdTransmit      = 0x09
	cmdVersion       = 0x11
	cmdReadersState  = 0x12
	maxReaderName    = 128
	maxReaders       = 16
	readerStateSize  = maxReaderName + 3*4 + 36 + 2*4 // ATR (33) padded to 36
	scopeSystem      = 2
	shareShared      = 2
	protocolT0T1     = 3
	leaveCard        = 0
	resetCard        = 1
	maxRecv          = 0x10000
	pcscTimeout      = 2 * time.Minute
	scardSuccess     = 0
	scardNoSmartcard = 0x8010000c
	scardRemoved     = 0x80100069
	scardSharing     = 0x8010000b
	scardStopped     = 0x8010001e
	scardNoService   = 0x8010001d
)

func socketPath() string {
	if p := os.Getenv("PCSCLITE_CSOCK_NAME"); p != "" {
		return p
	}
	return "/run/pcscd/pcscd.comm"
}

type pcscError uint32

func (e pcscError) Error() string {
	switch uint32(e) {
	case scardNoSmartcard, scardRemoved:
		return "aucune carte dans le lecteur"
	case scardSharing:
		return "carte utilisée par un autre programme"
	case scardStopped, scardNoService:
		return "service pcscd arrêté ou incompatible"
	}
	return fmt.Sprintf("erreur PC/SC %#08x", uint32(e))
}

type daemon struct {
	mu   sync.Mutex
	conn net.Conn
	ctx  uint32
}

func openPCSC() (pcsc, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "unix", socketPath())
	if err != nil {
		return nil, fmt.Errorf("service pcscd injoignable (installez et démarrez pcscd) : %w", err)
	}
	d := &daemon{conn: conn}
	if err := d.handshake(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return d, nil
}

// call sends a command and reads an answer of len(resp) bytes.
func (d *daemon) call(cmd uint32, req []byte, resp []byte) error {
	_ = d.conn.SetDeadline(time.Now().Add(pcscTimeout))
	msg := make([]byte, 8+len(req))
	binary.LittleEndian.PutUint32(msg, uint32(len(req))) //nolint:gosec // G115: bounded by maxRecv.
	binary.LittleEndian.PutUint32(msg[4:], cmd)
	copy(msg[8:], req)
	if _, err := d.conn.Write(msg); err != nil {
		return fmt.Errorf("pcscd : %w", err)
	}
	if _, err := io.ReadFull(d.conn, resp); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return errors.New("pcscd a refusé la connexion (droits polkit ou version de protocole, voir le journal de pcscd)")
		}
		return fmt.Errorf("pcscd : %w", err)
	}
	return nil
}

func le32(b []byte, v ...uint32) []byte {
	for i, x := range v {
		binary.LittleEndian.PutUint32(b[4*i:], x)
	}
	return b
}

func (d *daemon) handshake() error {
	minor := uint32(pcscMinor)
	for attempt := 0; ; attempt++ {
		resp := make([]byte, 12)
		if err := d.call(cmdVersion, le32(make([]byte, 12), pcscMajor, minor, scardSuccess), resp); err != nil {
			return err
		}
		major, srvMinor, rv := binary.LittleEndian.Uint32(resp), binary.LittleEndian.Uint32(resp[4:]), binary.LittleEndian.Uint32(resp[8:])
		if rv == scardSuccess {
			break
		}
		if attempt > 0 || major != pcscMajor || srvMinor < pcscMinor || srvMinor > pcscMinorMax || srvMinor == minor {
			return fmt.Errorf("version du protocole de pcscd non prise en charge (%d.%d)", major, srvMinor)
		}
		minor = srvMinor
	}
	resp := make([]byte, 12)
	if err := d.call(cmdEstablish, le32(make([]byte, 12), scopeSystem, 0, scardSuccess), resp); err != nil {
		return err
	}
	if rv := binary.LittleEndian.Uint32(resp[8:]); rv != scardSuccess {
		return fmt.Errorf("pcscd : %w", pcscError(rv))
	}
	d.ctx = binary.LittleEndian.Uint32(resp[4:])
	return nil
}

func (d *daemon) readers() ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	resp := make([]byte, readerStateSize*maxReaders)
	if err := d.call(cmdReadersState, nil, resp); err != nil {
		return nil, err
	}
	var out []string
	for i := range maxReaders {
		rec := resp[i*readerStateSize:]
		name := rec[:maxReaderName]
		if name[0] == 0 {
			continue
		}
		if j := strings.IndexByte(string(name), 0); j >= 0 {
			name = name[:j]
		}
		out = append(out, string(name))
	}
	return out, nil
}

type pcscCard struct {
	d        *daemon
	handle   uint32
	protocol uint32
	closed   bool
}

func (d *daemon) connect(reader string) (Transport, error) {
	if len(reader) >= maxReaderName {
		return nil, errors.New("nom de lecteur trop long")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	req := make([]byte, 4+maxReaderName+5*4)
	le32(req, d.ctx)
	copy(req[4:], reader)
	le32(req[4+maxReaderName:], shareShared, protocolT0T1, 0, 0, scardSuccess)
	resp := make([]byte, len(req))
	if err := d.call(cmdConnect, req, resp); err != nil {
		return nil, err
	}
	off := 4 + maxReaderName
	if rv := binary.LittleEndian.Uint32(resp[off+16:]); rv != scardSuccess {
		return nil, pcscError(rv)
	}
	c := &pcscCard{d: d, handle: binary.LittleEndian.Uint32(resp[off+8:]), protocol: binary.LittleEndian.Uint32(resp[off+12:])}
	// One transaction for the whole session: no other program talks to
	// the card between our commands.
	b := make([]byte, 8)
	if err := d.call(cmdBegin, le32(make([]byte, 8), c.handle, scardSuccess), b); err != nil {
		return nil, err
	}
	if rv := binary.LittleEndian.Uint32(b[4:]); rv != scardSuccess {
		_ = d.disconnect(c.handle, leaveCard)
		return nil, pcscError(rv)
	}
	return c, nil
}

func (d *daemon) disconnect(handle, disposition uint32) error {
	resp := make([]byte, 12)
	if err := d.call(cmdDisconnect, le32(make([]byte, 12), handle, disposition, scardSuccess), resp); err != nil {
		return err
	}
	if rv := binary.LittleEndian.Uint32(resp[8:]); rv != scardSuccess {
		return pcscError(rv)
	}
	return nil
}

func (c *pcscCard) Transmit(apdu []byte) ([]byte, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if c.closed {
		return nil, errors.New("carte fermée")
	}
	req := le32(make([]byte, 32+len(apdu)), c.handle, c.protocol, 8, uint32(len(apdu)), 0, 0, maxRecv, scardSuccess) //nolint:gosec // G115: bounded by maxRecv.
	copy(req[32:], apdu)
	// pcscd reads the structure, then the command.
	_ = c.d.conn.SetDeadline(time.Now().Add(pcscTimeout))
	msg := le32(make([]byte, 8), 32, cmdTransmit)
	if _, err := c.d.conn.Write(append(msg, req...)); err != nil {
		return nil, fmt.Errorf("pcscd : %w", err)
	}
	resp := make([]byte, 32)
	if _, err := io.ReadFull(c.d.conn, resp); err != nil {
		return nil, fmt.Errorf("pcscd : %w", err)
	}
	if rv := binary.LittleEndian.Uint32(resp[28:]); rv != scardSuccess {
		return nil, pcscError(rv)
	}
	n := binary.LittleEndian.Uint32(resp[24:])
	if n > maxRecv {
		return nil, errors.New("pcscd : réponse trop longue")
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(c.d.conn, out); err != nil {
		return nil, fmt.Errorf("pcscd : %w", err)
	}
	return out, nil
}

// Close ends the transaction and resets the card: the verified PIN and
// management key are forgotten.
func (c *pcscCard) Close() error {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	resp := make([]byte, 12)
	errEnd := c.d.call(cmdEnd, le32(make([]byte, 12), c.handle, leaveCard, scardSuccess), resp)
	return errors.Join(errEnd, c.d.disconnect(c.handle, resetCard))
}

func (d *daemon) release() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	resp := make([]byte, 8)
	err := d.call(cmdRelease, le32(make([]byte, 8), d.ctx, scardSuccess), resp)
	return errors.Join(err, d.conn.Close())
}
