// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package ownerlisten

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/Microsoft/go-winio"
	"github.com/go-authn/peercred"
	"golang.org/x/sys/windows"
)

// Seams the tests replace.
var (
	listenPipe = winio.ListenPipe
	dialPipe   = winio.DialPipeContext
	clientSID  = peercred.PipeClientSID
	selfSID    = currentSID
)

const pipePrefix = `\\.\pipe\`

// maxPipeName is the limit of a pipe name without the prefix (CreateNamedPipe:
// 256 characters).
const maxPipeName = 256

func currentSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// validSID reports whether s is a string SID (S-1-5-...): it ends up inside a
// security descriptor string, so nothing else may pass.
func validSID(s string) bool {
	if len(s) < 5 || !strings.HasPrefix(s, "S-") {
		return false
	}
	for _, r := range s {
		if r != '-' && r != 'S' && (r < '0' || r > '9') {
			return false
		}
	}
	// The SID must also parse, not merely look like one.
	_, err := windows.StringToSid(s)
	return err == nil
}

// pipeSDDL is the security descriptor of the pipe: a protected DACL (nothing
// inherited) with one entry, all access for the SID. LocalSystem and the
// administrators are not named: a pipe that grants them nothing is one fewer
// thing to reason about.
func pipeSDDL(sid string) string { return "D:P(A;;GA;;;" + sid + ")" }

func resolveSID(principal string) (string, error) {
	if principal == "" {
		return selfSID()
	}
	if !validSID(principal) {
		return "", fmt.Errorf("%w: %q is not a string SID", ErrInvalidPrincipal, clip(principal))
	}
	return principal, nil
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

func checkName(addr string) error {
	if !strings.HasPrefix(strings.ToLower(addr), strings.ToLower(pipePrefix)) {
		return fmt.Errorf("%w: %q is not a pipe name (%sNAME)", ErrUnsafePath, clip(addr), pipePrefix)
	}
	name := addr[len(pipePrefix):]
	if name == "" || len(name) > maxPipeName || strings.ContainsAny(name, `\/`) {
		return fmt.Errorf("%w: bad pipe name %q", ErrUnsafePath, clip(name))
	}
	return nil
}

type pipeListener struct {
	net.Listener
	sid string
}

func (l *pipeListener) check(c net.Conn) error { return checkSID(c, l.sid) }

func checkSID(c net.Conn, want string) error {
	got, err := clientSID(c)
	if err != nil {
		return &RefusedError{Reason: ErrUnidentified, Want: want, Err: err}
	}
	if !strings.EqualFold(got, want) {
		return &RefusedError{Reason: ErrWrongPeer, Got: got, Want: want}
	}
	return nil
}

func authorize(c net.Conn, opt Options) error {
	sid, err := resolveSID(opt.Principal)
	if err != nil {
		return err
	}
	return checkSID(c, sid)
}

// listen creates the pipe. go-winio v0.6.4 (pipe.go, makeServerPipeHandle)
// makes the first instance with the FILE_CREATE disposition (a pipe of that
// name that exists is an error, never shared) and FILE_PIPE_REJECT_REMOTE_CLIENTS
// (nobody over SMB).
func listen(addr string, opt Options) (checker, error) {
	if err := checkName(addr); err != nil {
		return nil, err
	}
	sid, err := resolveSID(opt.Principal)
	if err != nil {
		return nil, err
	}
	l, err := listenPipe(addr, &winio.PipeConfig{SecurityDescriptor: pipeSDDL(sid)})
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			// The first-instance flag: the name exists and is not ours.
			return nil, fmt.Errorf("%w: %s", ErrInUse, addr)
		}
		return nil, err
	}
	return &pipeListener{Listener: l, sid: sid}, nil
}

// Dial connects to a pipe made by Listen. Windows offers no check of the
// SERVER's account here: a process that created the pipe name before the
// broker started would be talked to (see the README, "open risks").
func Dial(ctx context.Context, addr string) (net.Conn, error) {
	if err := checkName(addr); err != nil {
		return nil, err
	}
	return dialPipe(ctx, addr)
}
