// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package ownerlisten

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	netapi32     = windows.NewLazySystemDLL("netapi32.dll")
	procUserAdd  = netapi32.NewProc("NetUserAdd")
	procUserDel  = netapi32.NewProc("NetUserDel")
	advapi32     = windows.NewLazySystemDLL("advapi32.dll")
	procLogon    = advapi32.NewProc("LogonUserW")
	userInfo1Lvl = uintptr(1)
)

// userInfo1 is USER_INFO_1 (lmaccess.h).
type userInfo1 struct {
	Name, Password *uint16
	PasswordAge    uint32
	Priv           uint32
	HomeDir        *uint16
	Comment        *uint16
	Flags          uint32
	ScriptPath     *uint16
}

// skipOrFail skips on a developer machine and FAILS in CI, where a skipped
// test would prove nothing.
func skipOrFail(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") != "" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// probeUser is a throwaway local account that exists for one test: a second,
// REAL account, so that a listener run by this process and a principal that is
// not this process's account can be told apart by the kernel.
type probeUser struct {
	name string
	sid  string
	tok  windows.Token // an impersonation token of the account
}

func newProbeUser(t *testing.T) *probeUser {
	t.Helper()
	b := make([]byte, 6)
	rand.Read(b)
	name := "olprobe" + hex.EncodeToString(b)
	// A password that meets any complexity policy; the account lives for one test.
	pw := "Aa1!" + hex.EncodeToString(b) + "zZ9#"
	n16, _ := windows.UTF16PtrFromString(name)
	p16, _ := windows.UTF16PtrFromString(pw)
	info := userInfo1{Name: n16, Password: p16, Priv: 1, Flags: 0x0001 | 0x10000} // UF_SCRIPT | UF_DONT_EXPIRE_PASSWD
	var parm uint32
	r, _, _ := procUserAdd.Call(0, userInfo1Lvl, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parm)))
	if r != 0 {
		skipOrFail(t, "cannot create a local account (NetUserAdd status %d): needs an administrator", r)
	}
	t.Cleanup(func() { procUserDel.Call(0, uintptr(unsafe.Pointer(n16))) })
	sid, _, _, err := windows.LookupSID("", name)
	if err != nil {
		t.Fatal(err)
	}
	dom, _ := windows.UTF16PtrFromString(".")
	var primary windows.Token
	const logon32LogonNetwork, logon32ProviderDefault = 3, 0
	ok, _, e := procLogon.Call(uintptr(unsafe.Pointer(n16)), uintptr(unsafe.Pointer(dom)), uintptr(unsafe.Pointer(p16)),
		logon32LogonNetwork, logon32ProviderDefault, uintptr(unsafe.Pointer(&primary)))
	if ok == 0 {
		skipOrFail(t, "cannot log the probe account on: %v", e)
	}
	defer primary.Close()
	var imp windows.Token
	if err := windows.DuplicateTokenEx(primary, windows.TOKEN_ALL_ACCESS, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &imp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { imp.Close() })
	return &probeUser{name: name, sid: sid.String(), tok: imp}
}

// dial opens the pipe as the probe account: on a thread of its own, wearing the
// account's token while the connection is made.
func (u *probeUser) dial(t *testing.T, addr string) (net.Conn, error) {
	t.Helper()
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread dies with the goroutine, still impersonating or not
		if err := windows.SetThreadToken(nil, u.tok); err != nil {
			ch <- res{nil, err}
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c, err := Dial(ctx, addr)
		windows.RevertToSelf()
		ch <- res{c, err}
	}()
	r := <-ch
	return r.c, r.err
}

// W1: the listener runs as one account, the principal is ANOTHER real account.
// The principal connects (the connection is served), and go-winio then opens the
// next instance of the pipe as the LISTENER's account, against the pipe's DACL:
// that account must be in it, or every Accept after the first fails. Two
// connections in a row are served, both Accepts return a connection.
func TestListenerAccountDifferentFromThePrincipalKeepsAccepting(t *testing.T) {
	u := newProbeUser(t)
	addr := pipeName(t)
	ln, err := Listen(addr, Options{Principal: u.sid})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// The dialing thread is this process: report it as the principal.
	setFakeSID(t, func(net.Conn) (string, error) { return u.sid, nil })
	for i := 0; i < 3; i++ {
		type res struct {
			c   net.Conn
			err error
		}
		ch := make(chan res, 1)
		go func() { c, err := ln.Accept(); ch <- res{c, err} }()
		cc, err := u.dial(t, addr)
		if err != nil {
			t.Fatalf("dial %d as the principal: %v", i, err)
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
