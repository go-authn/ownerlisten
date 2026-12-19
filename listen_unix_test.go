// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package ownerlisten

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-authn/peercred"
)

type credFn = func(net.Conn) (peercred.Cred, error)

// The seams are replaced once, here, by wrappers that consult an atomic: a
// test switches the fake on and off without writing a package variable that a
// server goroutine of the same test may be reading.
var fakePeer, fakeDialPeer atomic.Pointer[credFn]

func init() {
	realPeer, realDial := peerCred, dialPeerCred
	peerCred = func(c net.Conn) (peercred.Cred, error) {
		if f := fakePeer.Load(); f != nil {
			return (*f)(c)
		}
		return realPeer(c)
	}
	dialPeerCred = func(c net.Conn) (peercred.Cred, error) {
		if f := fakeDialPeer.Load(); f != nil {
			return (*f)(c)
		}
		return realDial(c)
	}
	// The walk up the ancestors ends at the root. A walk that did not would ask
	// about the same directory for ever and hang the whole suite: the same
	// answer asked for again and again is turned into an error, so the failure
	// is an assertion in the test that made the call.
	fsys.lstatAnc = lstatBounded
}

var (
	boundMu      sync.Mutex
	boundLast    string
	boundRepeats int
)

// lstatBounded is os.Lstat that fails once the same path is asked for 50
// times in a row; the tests that fake the ancestors call it too.
func lstatBounded(p string) (os.FileInfo, error) {
	boundMu.Lock()
	if p == boundLast {
		boundRepeats++
	} else {
		boundLast, boundRepeats = p, 0
	}
	stuck := boundRepeats >= 50
	boundMu.Unlock()
	if stuck {
		return nil, errors.New("the walk up the ancestors does not end")
	}
	return os.Lstat(p)
}

func setFake(t *testing.T, p *atomic.Pointer[credFn], f credFn) {
	t.Helper()
	p.Store(&f)
	t.Cleanup(func() { p.Store(nil) })
}

// shortDir is a directory whose path leaves room for a socket name: a unix
// socket path is limited to about 104 bytes, and t.TempDir on macOS is long.
func shortDir(t *testing.T) string {
	t.Helper()
	// On Linux the sticky /tmp, not $TMPDIR: a build host may keep $TMPDIR
	// under a group-writable directory, which Listen rightly refuses.
	base := ""
	if runtime.GOOS == "linux" {
		base = "/tmp"
	}
	d, err := os.MkdirTemp(base, "ol")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	// Without symbolic links (macOS keeps /var -> /private/var): Listen
	// resolves its parent, and the tests compare paths.
	if r, err := filepath.EvalSymlinks(d); err == nil {
		d = r
	}
	return d
}

func listenOK(t *testing.T, addr string, opt Options) net.Listener {
	t.Helper()
	ln, err := Listen(addr, opt)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func TestOwnerConnectsAndModesHold(t *testing.T) {
	d := shortDir(t)
	addr := filepath.Join(d, "s", "sock")
	ln := listenOK(t, addr, Options{})
	done := serveOne(t, ln)
	roundTrip(t, addr)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	di, _ := os.Stat(filepath.Dir(addr))
	if di.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v", di.Mode().Perm())
	}
	si, _ := os.Lstat(addr)
	if si.Mode().Perm() != 0o600 || si.Mode().Type() != os.ModeSocket {
		t.Errorf("socket mode %v", si.Mode())
	}
}

func TestPrincipalByNumberAndAuthorize(t *testing.T) {
	d := shortDir(t)
	addr := filepath.Join(d, "s", "sock")
	self := strconv.Itoa(os.Geteuid())
	ln := listenOK(t, addr, Options{Principal: self})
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
		t.Errorf("own uid: %v", err)
	}
	err = Authorize(sc, Options{Principal: strconv.Itoa(os.Geteuid() + 1)})
	if !errors.Is(err, ErrWrongPeer) || !errors.Is(err, ErrRefused) {
		t.Errorf("other uid: %v", err)
	}
	if err := Authorize(sc, Options{Principal: "no such user for ownerlisten"}); !errors.Is(err, ErrInvalidPrincipal) {
		t.Errorf("bad principal: %v", err)
	}
	var re *RefusedError
	if !errors.As(Authorize(sc, Options{Principal: strconv.Itoa(os.Geteuid() + 1)}), &re) || re.Want == "" || re.Got == "" {
		t.Errorf("RefusedError fields: %+v", re)
	}
}

func TestWrongPeerIsRefusedAndAcceptGoesOn(t *testing.T) {
	d := shortDir(t)
	addr := filepath.Join(d, "s", "sock")
	on, ch := refusals()
	ln := listenOK(t, addr, Options{OnRefuse: on})
	other := peercred.Cred{UID: uint32(os.Geteuid()) + 1}
	setFake(t, &fakePeer, func(net.Conn) (peercred.Cred, error) { return other, nil })

	done := serveOne(t, ln)
	c1, err := net.Dial("unix", addr) // a stranger (as far as the seam says)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	err = waitRefusal(t, ch)
	if !errors.Is(err, ErrWrongPeer) || !errors.Is(err, ErrRefused) || errors.Is(err, ErrUnidentified) {
		t.Fatalf("refusal = %v", err)
	}
	// The stranger's connection was closed by the listener.
	c1.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c1.Read(make([]byte, 1)); err == nil {
		t.Error("the refused connection stayed open")
	}
	// And the listener still serves the owner.
	fakePeer.Store(nil)
	roundTrip(t, addr)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestUnidentifiedPeerIsRefused(t *testing.T) {
	d := shortDir(t)
	addr := filepath.Join(d, "s", "sock")
	on, ch := refusals()
	ln := listenOK(t, addr, Options{OnRefuse: on})
	cause := errors.New("the kernel said nothing")
	setFake(t, &fakePeer, func(net.Conn) (peercred.Cred, error) { return peercred.Cred{}, cause })
	go ln.Accept()
	c, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = waitRefusal(t, ch)
	if !errors.Is(err, ErrUnidentified) || !errors.Is(err, ErrRefused) || !errors.Is(err, cause) || errors.Is(err, ErrWrongPeer) {
		t.Fatalf("refusal = %v", err)
	}
}

func TestListenRefusesUnsafeLocations(t *testing.T) {
	d := shortDir(t)
	t.Run("directory too open", func(t *testing.T) {
		dir := filepath.Join(d, "open")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		os.Chmod(dir, 0o755)
		if _, err := Listen(filepath.Join(dir, "s"), Options{}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("directory is a symlink", func(t *testing.T) {
		real := filepath.Join(d, "real")
		os.Mkdir(real, 0o700)
		link := filepath.Join(d, "link")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		if _, err := Listen(filepath.Join(link, "s"), Options{}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("a file at the address", func(t *testing.T) {
		dir := filepath.Join(d, "f")
		os.Mkdir(dir, 0o700)
		os.Chmod(dir, 0o700)
		addr := filepath.Join(dir, "s")
		os.WriteFile(addr, []byte("x"), 0o600)
		if _, err := Listen(addr, Options{}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("err = %v", err)
		}
		if b, _ := os.ReadFile(addr); string(b) != "x" {
			t.Error("a file that was not a socket was removed")
		}
	})
	t.Run("relative address", func(t *testing.T) {
		if _, err := Listen("rel/sock", Options{}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("missing parent", func(t *testing.T) {
		if _, err := Listen(filepath.Join(d, "no", "such", "sock"), Options{}); err == nil {
			t.Fatal("a missing parent was accepted")
		}
	})
	t.Run("live listener", func(t *testing.T) {
		addr := filepath.Join(d, "live", "sock")
		listenOK(t, addr, Options{})
		if _, err := Listen(addr, Options{}); !errors.Is(err, ErrInUse) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("stale socket is replaced", func(t *testing.T) {
		addr := filepath.Join(d, "stale", "sock")
		ln := listenOK(t, addr, Options{})
		ln.(*listener).Listener.(*unixListener).SetUnlinkOnClose(false)
		ln.Close()
		if _, err := os.Lstat(addr); err != nil {
			t.Fatalf("no stale socket to replace: %v", err)
		}
		listenOK(t, addr, Options{})
	})
}

func TestOtherPrincipalNeedsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may serve any uid")
	}
	d := shortDir(t)
	_, err := Listen(filepath.Join(d, "s", "sock"), Options{Principal: strconv.Itoa(os.Geteuid() + 1)})
	if !errors.Is(err, ErrInvalidPrincipal) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(d, "s")); err == nil {
		t.Error("a directory was made before the refusal")
	}
	_, err = Listen(filepath.Join(d, "s", "sock"), Options{Principal: "no such user for ownerlisten"})
	if !errors.Is(err, ErrInvalidPrincipal) {
		t.Fatalf("err = %v", err)
	}
}

func TestDialChecksTheServer(t *testing.T) {
	d := shortDir(t)
	addr := filepath.Join(d, "s", "sock")
	ln := listenOK(t, addr, Options{})
	go ln.Accept()
	setFake(t, &fakeDialPeer, func(net.Conn) (peercred.Cred, error) { return peercred.Cred{UID: uint32(os.Geteuid()) + 77}, nil })
	if _, err := Dial(context.Background(), addr); !errors.Is(err, ErrWrongPeer) {
		t.Errorf("a third account's server: %v", err)
	}
	setFake(t, &fakeDialPeer, func(net.Conn) (peercred.Cred, error) { return peercred.Cred{}, errors.New("no") })
	if _, err := Dial(context.Background(), addr); !errors.Is(err, ErrUnidentified) {
		t.Errorf("an unidentified server: %v", err)
	}
	fakeDialPeer.Store(nil)
	if _, err := tryDial(t, filepath.Join(d, "nothing")); err == nil {
		t.Error("dialled nothing")
	}
}
