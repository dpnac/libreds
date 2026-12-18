package piv

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Windows smart card service (winscard.dll).

var (
	winscard            = windows.NewLazySystemDLL("winscard.dll")
	procEstablish       = winscard.NewProc("SCardEstablishContext")
	procRelease         = winscard.NewProc("SCardReleaseContext")
	procListReaders     = winscard.NewProc("SCardListReadersW")
	procConnect         = winscard.NewProc("SCardConnectW")
	procDisconnect      = winscard.NewProc("SCardDisconnect")
	procBeginTransact   = winscard.NewProc("SCardBeginTransaction")
	procEndTransact     = winscard.NewProc("SCardEndTransaction")
	procTransmit        = winscard.NewProc("SCardTransmit")
	errNoReadersWindows = uintptr(0x8010002e) // SCARD_E_NO_READERS_AVAILABLE
)

const (
	winScopeUser    = 0
	winShareShared  = 2
	winProtocolT0T1 = 3
	winLeaveCard    = 0
	winResetCard    = 1
	winMaxRecv      = 65538
)

type winError uintptr

func (e winError) Error() string {
	switch uint32(e) { //nolint:gosec // G115: Win32 sizes and codes.
	case 0x8010000c, 0x80100069:
		return "aucune carte dans le lecteur"
	case 0x8010000b:
		return "carte utilisée par un autre programme"
	case 0x8010001d:
		return "service Carte à puce arrêté"
	}
	return fmt.Sprintf("erreur PC/SC %#08x", uint32(e)) //nolint:gosec // G115: Win32 sizes and codes.
}

type winPCSC struct {
	ctx uintptr
}

func openPCSC() (pcsc, error) {
	var ctx uintptr
	r, _, _ := procEstablish.Call(winScopeUser, 0, 0, uintptr(unsafe.Pointer(&ctx))) //nolint:gosec // G103: Win32 call.
	if r != 0 {
		return nil, fmt.Errorf("service Carte à puce : %w", winError(r))
	}
	return &winPCSC{ctx: ctx}, nil
}

func (p *winPCSC) readers() ([]string, error) {
	var n uint32
	r, _, _ := procListReaders.Call(p.ctx, 0, 0, uintptr(unsafe.Pointer(&n))) //nolint:gosec // G103: Win32 call.
	if r == errNoReadersWindows {
		return nil, nil
	}
	if r != 0 {
		return nil, winError(r)
	}
	buf := make([]uint16, n)
	r, _, _ = procListReaders.Call(p.ctx, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))) //nolint:gosec // G103: Win32 call.
	if r == errNoReadersWindows {
		return nil, nil
	}
	if r != 0 {
		return nil, winError(r)
	}
	var out []string
	start := 0
	for i := 0; i < int(n) && i < len(buf); i++ {
		if buf[i] == 0 {
			if i > start {
				out = append(out, windows.UTF16ToString(buf[start:i]))
			}
			start = i + 1
		}
	}
	return out, nil
}

type winCard struct {
	mu       sync.Mutex
	handle   uintptr
	protocol uint32
	closed   bool
}

func (p *winPCSC) connect(reader string) (Transport, error) {
	name, err := windows.UTF16PtrFromString(reader)
	if err != nil {
		return nil, fmt.Errorf("nom de lecteur : %w", err)
	}
	var handle uintptr
	var proto uint32
	r, _, _ := procConnect.Call(p.ctx, uintptr(unsafe.Pointer(name)), winShareShared, winProtocolT0T1, //nolint:gosec // G103: Win32 call.
		uintptr(unsafe.Pointer(&handle)), uintptr(unsafe.Pointer(&proto))) //nolint:gosec // G103: Win32 call.
	if r != 0 {
		return nil, winError(r)
	}
	if r, _, _ := procBeginTransact.Call(handle); r != 0 {
		_, _, _ = procDisconnect.Call(handle, winLeaveCard)
		return nil, winError(r)
	}
	return &winCard{handle: handle, protocol: proto}, nil
}

type ioRequest struct {
	protocol uint32
	length   uint32
}

func (c *winCard) Transmit(apdu []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, errors.New("carte fermée")
	}
	if len(apdu) == 0 {
		return nil, errors.New("commande vide")
	}
	pci := ioRequest{protocol: c.protocol, length: 8}
	out := make([]byte, winMaxRecv)
	n := uint32(len(out))                                                                                                        //nolint:gosec // G115: Win32 sizes and codes.
	r, _, _ := procTransmit.Call(c.handle, uintptr(unsafe.Pointer(&pci)), uintptr(unsafe.Pointer(&apdu[0])), uintptr(len(apdu)), //nolint:gosec // G103: Win32 call.
		0, uintptr(unsafe.Pointer(&out[0])), uintptr(unsafe.Pointer(&n))) //nolint:gosec // G103: Win32 call.
	if r != 0 {
		return nil, winError(r)
	}
	return out[:n], nil
}

func (c *winCard) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	_, _, _ = procEndTransact.Call(c.handle, winLeaveCard)
	if r, _, _ := procDisconnect.Call(c.handle, winResetCard); r != 0 {
		return winError(r)
	}
	return nil
}

func (p *winPCSC) release() error {
	if r, _, _ := procRelease.Call(p.ctx); r != 0 {
		return winError(r)
	}
	return nil
}
