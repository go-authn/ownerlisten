// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package ownerlisten

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type sidFn = func(net.Conn) (string, error)

// The seam is replaced once by a wrapper that consults an atomic, so a test
// never writes a package variable a server goroutine may be reading.
var fakeSID atomic.Pointer[sidFn]

func init() {
	real := clientSID
	clientSID = func(c net.Conn) (string, error) {
		if f := fakeSID.Load(); f != nil {
			return (*f)(c)
		}
		return real(c)
	}
}

func setFakeSID(t *testing.T, f sidFn) {
	t.Helper()
	fakeSID.Store(&f)
	t.Cleanup(func() { fakeSID.Store(nil) })
}

func pipeName(t *testing.T) string {
	t.Helper()
	b := make([]byte, 8)
	rand.Read(b)
	return pipePrefix + "ownerlisten-test-" + hex.EncodeToString(b)
}

func TestOwnerConnects(t *testing.T) {
	addr := pipeName(t)
	ln, err := Listen(addr, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := serveOne(t, ln)
	roundTrip(t, addr)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// setSelf makes the listener believe it runs as sid, for the DACL only.
func setSelf(t *testing.T, sid string) {
	t.Helper()
	old := selfSID
	selfSID = func() (string, error) { return sid, nil }
	t.Cleanup(func() { selfSID = old })
}

const (
	accountA = "S-1-5-21-1-2-3-1001"
	accountB = "S-1-5-21-1-2-3-1002"
)

// An account that is neither the principal nor the listener's is denied by the
// kernel: the dial fails with ACCESS_DENIED, with an Accept pending.
func TestOtherSIDCannotEvenConnect(t *testing.T) {
	setSelf(t, accountA) // the "daemon" is not this test process's account
	addr := pipeName(t)
	ln, err := Listen(addr, Options{Principal: accountB})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go ln.Accept()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dial(ctx, addr)
	if err == nil {
		c.Close()
		t.Fatal("the DACL let another account open the pipe")
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("the dial failed, but not with ACCESS_DENIED: %v", err)
	}
}

// W1: the listener's account differs from the principal. go-winio opens a
// further instance of the pipe for every Accept, against the DACL, so the
// listener's own account must be in it: two connections in a row are served.
func TestListenerAccountDifferentFromThePrincipalStillAccepts(t *testing.T) {
	addr := pipeName(t)
	ln, err := Listen(addr, Options{Principal: accountA})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// The peer is this very process: report it as the principal.
	setFakeSID(t, func(net.Conn) (string, error) { return accountA, nil })
	for i := 0; i < 2; i++ {
		type res struct {
			c   net.Conn
			err error
		}
		ch := make(chan res, 1)
		go func() { c, err := ln.Accept(); ch <- res{c, err} }()
		cc, err := Dial(context.Background(), addr)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		select {
		case r := <-ch:
			if r.err != nil {
				t.Fatalf("accept %d: %v", i, r.err)
			}
			r.c.Close()
		case <-time.After(10 * time.Second):
			t.Fatalf("accept %d timed out", i)
		}
		cc.Close()
	}
}

func TestPipeSDDL(t *testing.T) {
	if got, want := pipeSDDL(accountA, accountA), "D:P(A;;GA;;;"+accountA+")"; got != want {
		t.Errorf("same account: %q", got)
	}
	if got, want := pipeSDDL(accountA, "s-1-5-21-1-2-3-1001"), "D:P(A;;GA;;;"+accountA+")"; got != want {
		t.Errorf("same account, other case: %q", got)
	}
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL(accountA, accountB))
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if dacl.AceCount != 2 {
		t.Fatalf("%d entries", dacl.AceCount)
	}
	masks := map[string]uint32{}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		masks[sid.String()] = uint32(ace.Mask)
	}
	p := masks[accountA]
	// What the principal can do: read, write data, synchronize.
	for name, bit := range map[string]uint32{
		"FILE_READ_DATA": windows.FILE_READ_DATA, "FILE_WRITE_DATA": windows.FILE_WRITE_DATA,
		"SYNCHRONIZE": windows.SYNCHRONIZE,
	} {
		if p&bit == 0 {
			t.Errorf("the principal lacks %s", name)
		}
	}
	// What it must not: create an instance (FILE_APPEND_DATA on a pipe), change
	// the DACL or the owner, delete.
	for name, bit := range map[string]uint32{
		"FILE_CREATE_PIPE_INSTANCE": windows.FILE_APPEND_DATA, "WRITE_DAC": windows.WRITE_DAC,
		"WRITE_OWNER": windows.WRITE_OWNER, "DELETE": windows.DELETE,
		"GENERIC_ALL": windows.GENERIC_ALL, "GENERIC_WRITE": windows.GENERIC_WRITE,
	} {
		if p&bit != 0 {
			t.Errorf("the principal holds %s (mask %#x)", name, p)
		}
	}
	if masks[accountB] != windows.GENERIC_ALL {
		t.Errorf("the listener's account holds %#x", masks[accountB])
	}
}

func TestWrongSIDIsRefusedAndAcceptGoesOn(t *testing.T) {
	addr := pipeName(t)
	on, ch := refusals()
	ln, err := Listen(addr, Options{OnRefuse: on})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	setFakeSID(t, func(net.Conn) (string, error) { return "S-1-5-21-1-2-3-1001", nil })

	done := serveOne(t, ln)
	c1, err := Dial(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	err = waitRefusal(t, ch)
	if !errors.Is(err, ErrWrongPeer) || !errors.Is(err, ErrRefused) {
		t.Fatalf("refusal = %v", err)
	}
	fakeSID.Store(nil)
	roundTrip(t, addr)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestUnidentifiedClientIsRefused(t *testing.T) {
	addr := pipeName(t)
	on, ch := refusals()
	ln, err := Listen(addr, Options{OnRefuse: on})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cause := errors.New("no token")
	setFakeSID(t, func(net.Conn) (string, error) { return "", cause })
	go ln.Accept()
	c, err := Dial(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = waitRefusal(t, ch)
	if !errors.Is(err, ErrUnidentified) || !errors.Is(err, cause) || errors.Is(err, ErrWrongPeer) {
		t.Fatalf("refusal = %v", err)
	}
}

func TestSecondListenerOnTheSameNameIsRefused(t *testing.T) {
	addr := pipeName(t)
	ln, err := Listen(addr, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, err = Listen(addr, Options{})
	if err == nil {
		t.Fatal("a second first-instance pipe was created")
	}
	t.Logf("second Listen: %v", err)
	if !errors.Is(err, ErrInUse) {
		t.Fatalf("second Listen = %v, want ErrInUse", err)
	}
}

func TestAuthorize(t *testing.T) {
	addr := pipeName(t)
	ln, err := Listen(addr, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acc := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); acc <- c }()
	cc, err := Dial(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	sc := <-acc
	defer sc.Close()
	if err := Authorize(sc, Options{}); err != nil {
		t.Errorf("own SID: %v", err)
	}
	if err := Authorize(sc, Options{Principal: "S-1-5-18"}); !errors.Is(err, ErrWrongPeer) {
		t.Errorf("other SID: %v", err)
	}
	if err := Authorize(sc, Options{Principal: "S-1-5-1;x"}); !errors.Is(err, ErrInvalidPrincipal) {
		t.Errorf("bad SID: %v", err)
	}
}

func TestRefusesBadInput(t *testing.T) {
	for _, tc := range []struct {
		name string
		addr string
		opt  Options
		want error
	}{
		{"not a pipe name", `C:\x\y`, Options{}, ErrUnsafePath},
		{"empty name", pipePrefix, Options{}, ErrUnsafePath},
		{"slash in name", pipePrefix + `a\b`, Options{}, ErrUnsafePath},
		{"too long", pipePrefix + string(make([]byte, 300)), Options{}, ErrUnsafePath},
		{"SDDL injection", pipePrefix + "x", Options{Principal: "S-1-5-18)(A;;GA;;;WD"}, ErrInvalidPrincipal},
		{"not a SID", pipePrefix + "x", Options{Principal: "alice"}, ErrInvalidPrincipal},
	} {
		if _, err := Listen(tc.addr, tc.opt); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
	if _, err := Dial(context.Background(), `C:\x`); !errors.Is(err, ErrUnsafePath) {
		t.Errorf("Dial: %v", err)
	}
}

func TestValidSID(t *testing.T) {
	for s, want := range map[string]bool{
		"S-1-5-18":            true,
		"S-1-5-19":            true,
		"S-1-5-21-1-2-3-1001": true,
		"S-1-5-21-1-2-3-500":  true,
		"S-1-5-80-1-2-3-4-5":  true,
		"S-1-12-1-1-2-3-4":    true,
		"S-1-1-0":             false, // Everyone
		"S-1-5-11":            false, // Authenticated Users
		"S-1-5-32-544":        false, // Administrators
		"S-1-5-21-1-2-3-513":  false, // Domain Users
		"S-1-5-21-1-2-3-999":  false,
		"S-1-5-21-1-2-3":      false, // a domain, not an account
		"":                    false,
		"S-":                  false,
		"S-1-5-18)":           false,
		"WD":                  false,
		"S-1-5-x":             false,
	} {
		if got := validSID(s); got != want {
			t.Errorf("validSID(%q) = %v", s, got)
		}
	}
}
