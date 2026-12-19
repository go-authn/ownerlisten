// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package ownerlisten

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/Microsoft/go-winio"
	"github.com/go-authn/peercred"
	"golang.org/x/sys/windows"
)

// Seams the tests replace.
var (
	listenPipe = winio.ListenPipe
	dialPipe   = winio.DialPipeAccess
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

// validSID reports whether s is the string SID of an ACCOUNT (a user, not a
// group and not a well-known group such as Everyone or Administrators): it ends
// up inside a security descriptor string, so nothing else may pass.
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
	if _, err := windows.StringToSid(s); err != nil {
		return false
	}
	return isUserSID(s)
}

// isUserSID accepts the shapes an account SID has, and nothing else:
//
//	S-1-5-18, -19, -20            LocalSystem, LocalService, NetworkService
//	S-1-5-21-a-b-c-RID            local or domain account, RID 500, 501 or >= 1000
//	S-1-5-80-a-b-c-d-e            service account (NT SERVICE\name)
//	S-1-12-1-a-b-c-d              Microsoft Entra ID account
//
// Group RIDs (513 Domain Users, 544 Administrators...) and the well-known
// groups (Everyone S-1-1-0, Authenticated Users S-1-5-11...) are refused: a
// pipe is for one account.
func isUserSID(s string) bool {
	p := strings.Split(s, "-")
	num := func(i int) (uint64, bool) {
		n, err := strconv.ParseUint(p[i], 10, 32)
		return n, err == nil
	}
	switch {
	case len(p) == 4 && p[1] == "1" && p[2] == "5":
		n, ok := num(3)
		return ok && (n == 18 || n == 19 || n == 20)
	case len(p) == 8 && p[1] == "1" && p[2] == "5" && p[3] == "21":
		n, ok := num(7)
		return ok && (n == 500 || n == 501 || n >= 1000)
	case len(p) == 9 && p[1] == "1" && p[2] == "5" && p[3] == "80":
		return true
	case len(p) == 8 && p[1] == "1" && p[2] == "12" && p[3] == "1":
		return true
	}
	return false
}

// principalRights is what the principal gets on the pipe: FILE_GENERIC_READ
// (0x120089) plus FILE_WRITE_DATA (0x2) and nothing more. Not FILE_APPEND_DATA
// (0x4), which on a pipe is FILE_CREATE_PIPE_INSTANCE: whoever holds it can
// create another instance of the pipe and so answer clients in the broker's
// place; not WRITE_DAC, not WRITE_OWNER. Dial asks for exactly these rights.
// (Microsoft, "Named Pipe Security and Access Rights".)
const principalRights = windows.FILE_GENERIC_READ | windows.FILE_WRITE_DATA

// pipeSDDL is the security descriptor of the pipe: a protected DACL (nothing
// inherited). The principal gets principalRights. The account that runs the
// listener gets all access, and must: go-winio opens a further instance for
// every Accept, with read and write access, against this same DACL. When the
// listener runs as the principal, the single entry is all access. Nobody else
// is named, not LocalSystem and not the administrators.
func pipeSDDL(principal, daemon string) string {
	if strings.EqualFold(principal, daemon) {
		return "D:P(A;;GA;;;" + principal + ")"
	}
	return "D:P(A;;0x" + strconv.FormatUint(principalRights, 16) + ";;;" + principal + ")(A;;GA;;;" + daemon + ")"
}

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
	daemon, err := selfSID()
	if err != nil {
		return nil, fmt.Errorf("reading the account of this process: %w", err)
	}
	if _, err := windows.StringToSid(daemon); err != nil {
		return nil, fmt.Errorf("the account of this process is not a SID: %w", err)
	}
	l, err := listenPipe(addr, &winio.PipeConfig{SecurityDescriptor: pipeSDDL(sid, daemon)})
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			// The first-instance flag: the name exists and is not ours.
			return nil, fmt.Errorf("%w: %s", ErrInUse, addr)
		}
		return nil, err
	}
	return &pipeListener{Listener: l, sid: sid}, nil
}

// Dial connects to a pipe made by Listen, with exactly the access the pipe
// grants its principal (read, and write data: not the right to create an
// instance). Windows offers no check of the SERVER's account here: a process
// that created the pipe name before the broker started would be talked to,
// and a non-administrator cannot read the token of a service to find out
// (see the README, "open risks"). Only the client side of the check exists.
func Dial(ctx context.Context, addr string) (net.Conn, error) {
	if err := checkName(addr); err != nil {
		return nil, err
	}
	return dialPipe(ctx, addr, principalRights)
}
