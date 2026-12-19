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

func TestOtherSIDCannotEvenConnect(t *testing.T) {
	self, err := currentSID()
	if err != nil {
		t.Fatal(err)
	}
	other := "S-1-5-18" // LocalSystem
	if self == other {
		other = "S-1-5-19"
	}
	addr := pipeName(t)
	ln, err := Listen(addr, Options{Principal: other})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// The DACL grants only that SID: opening the pipe is denied by the kernel.
	if c, err := Dial(ctx, addr); err == nil {
		c.Close()
		t.Fatal("the DACL let another account open the pipe")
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
	if _, err := Listen(addr, Options{}); err == nil {
		t.Fatal("a second first-instance pipe was created")
	} else {
		t.Logf("second Listen: %v", err)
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
		"S-1-5-21-1-2-3-1001": true,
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
