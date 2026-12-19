// SPDX-License-Identifier: BSD-3-Clause

// Package ownerlisten is a local listener that only one account can connect to:
// the user running the program, or the one account the caller names.
//
// It is the union of the checks the fleet's local services used to carry each
// its own copy of:
//
//   - Windows: a named pipe whose DACL is "D:P(A;;GA;;;<SID>)" (protected,
//     one entry), created as the FIRST instance of its name
//     (FILE_FLAG_FIRST_PIPE_INSTANCE: a pipe another process already made is
//     an error, never shared) and with PIPE_REJECT_REMOTE_CLIENTS, then, after
//     accept, the SID in the token of the client's process is compared with
//     the one allowed.
//   - Unix: a directory owned by THIS process (made here, mode 0700; refused,
//     and left as it is, when it already exists and is not exactly that, is
//     owned by anybody else, or is a symbolic link), under ancestors that only
//     root and this user can change, a socket of mode 0600 in it owned by the
//     allowed uid, then, after accept, the uid the kernel recorded for the
//     peer is compared with the one allowed. When root serves another uid, the
//     directory stays root's (mode 0711: the uid can walk through it, not
//     list it, and cannot rename or remove anything in it).
//
// # Refusal is the default
//
// A caller that cannot be identified is refused, never admitted: there is no
// "unknown, carry on". Every refusal is a *RefusedError (errors.Is ErrRefused,
// and ErrWrongPeer or ErrUnidentified for the reason); the listener closes
// that connection and keeps accepting, so one stranger cannot stop the
// service, and reports the refusal to Options.OnRefuse.
package ownerlisten

import (
	"errors"
	"fmt"
	"net"
)

// Errors a caller can test with errors.Is.
var (
	// ErrRefused wraps every connection the listener turned away.
	ErrRefused = errors.New("ownerlisten: peer refused")
	// ErrWrongPeer: the peer was identified and is not the allowed account.
	ErrWrongPeer = errors.New("ownerlisten: the peer is not the allowed account")
	// ErrUnidentified: the system could not say who the peer is.
	ErrUnidentified = errors.New("ownerlisten: the peer could not be identified")

	// ErrInvalidPrincipal: Options.Principal is not an account of this system's kind.
	ErrInvalidPrincipal = errors.New("ownerlisten: invalid principal")
	// ErrUnsafePath: the socket directory (or socket) exists and is not what a
	// private one must be, or the name is not acceptable. It is refused, never
	// repaired: somebody else may have made it.
	ErrUnsafePath = errors.New("ownerlisten: unsafe socket location")
	// ErrInUse: a live listener already answers at the address.
	ErrInUse = errors.New("ownerlisten: address already in use")
	// ErrUnsupported: this operating system has no local channel that can be
	// restricted to one account.
	ErrUnsupported = errors.New("ownerlisten: unsupported on this operating system")
)

// RefusedError is a connection the listener turned away.
type RefusedError struct {
	// Reason is ErrWrongPeer or ErrUnidentified.
	Reason error
	// Got is who the system said the peer is ("uid 1001", an SID), or "" when
	// it could not say.
	Got string
	// Want is the allowed account.
	Want string
	// Err is the lookup failure behind ErrUnidentified.
	Err error
}

func (e *RefusedError) Error() string {
	switch {
	case errors.Is(e.Reason, ErrWrongPeer):
		return fmt.Sprintf("ownerlisten: peer refused: it is %s, not %s", e.Got, e.Want)
	default:
		return fmt.Sprintf("ownerlisten: peer refused: it could not be identified: %v", e.Err)
	}
}

// Is makes errors.Is(err, ErrRefused) and errors.Is(err, <reason>) true.
func (e *RefusedError) Is(target error) bool { return target == ErrRefused || target == e.Reason }

// Unwrap exposes the lookup failure.
func (e *RefusedError) Unwrap() error { return e.Err }

// Options configure Listen and Dial.
type Options struct {
	// Principal is the one account allowed to connect. Empty means the account
	// this process runs as.
	//
	// On Unix it is a uid or a user name; a string of decimal digits is ALWAYS
	// a uid, never looked up as a name, and 4294967295 is no uid. Naming an
	// account other than the process's own needs root (the socket is given to
	// it).
	// On Windows it is a string SID (S-1-5-...).
	Principal string

	// OnRefuse, when not nil, is told about every refused connection. It runs
	// in Accept's goroutine and must not block.
	OnRefuse func(error)
}

// Listen opens addr, which only Options.Principal can connect to.
//
// addr is a socket path on Unix (its directory is created 0700 when absent;
// its parent must exist) and a pipe name on Windows, \\.\pipe\NAME.
//
// The returned listener's Accept returns only connections whose peer was
// identified as the allowed account.
func Listen(addr string, opt Options) (net.Listener, error) {
	l, err := listen(addr, opt)
	if err != nil {
		return nil, err
	}
	return &listener{Listener: l, opt: opt, check: l.check}, nil
}

// checker is what a platform's raw listener adds to net.Listener: the identity
// check of one accepted connection.
type checker interface {
	net.Listener
	check(c net.Conn) error
}

type listener struct {
	net.Listener
	opt   Options
	check func(net.Conn) error
}

// Accept returns the next connection from the allowed account. Connections
// from anybody else are closed and reported to Options.OnRefuse.
func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if cerr := l.check(c); cerr != nil {
			c.Close()
			if l.opt.OnRefuse != nil {
				l.opt.OnRefuse(cerr)
			}
			continue
		}
		return c, nil
	}
}

// Authorize is the identity check Accept makes, for a connection obtained
// another way: nil only when the peer of c is the account Options.Principal
// names. Anything else, including a failed lookup, is a *RefusedError.
func Authorize(c net.Conn, opt Options) error { return authorize(c, opt) }
