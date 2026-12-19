// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package ownerlisten

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"

	"github.com/go-authn/peercred"
)

// Seams the tests replace.
var (
	peerCred     = peercred.Of // identity of a client, in Accept
	dialPeerCred = peercred.Of // identity of the server, in Dial
	euid         = os.Geteuid
)

// fsys holds the system calls whose failure the tests must be able to force:
// most of them cannot fail on a healthy machine, and a guard that no test
// can reach is a guard nobody has seen work.
var fsys = struct {
	lstat  func(string) (os.FileInfo, error)
	fchmod func(fd int, mode uint32) error
	fchown func(fd, uid, gid int) error
	fstat  func(fd int, st *syscall.Stat_t) error
	lchown func(path string, uid, gid int) error
	bind   func(addr string) (*net.UnixListener, error)
	lookup func(name string) (*user.User, error)
}{
	lstat:  os.Lstat,
	fchmod: syscall.Fchmod,
	fchown: syscall.Fchown,
	fstat:  syscall.Fstat,
	lchown: os.Lchown,
	bind:   bind,
	lookup: user.Lookup,
}

// bind creates the socket under umask 0177, so that it is born 0600.
func bind(addr string) (*net.UnixListener, error) {
	umaskMu.Lock()
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", addr)
	syscall.Umask(old)
	umaskMu.Unlock()
	if err != nil {
		return nil, err
	}
	return ln.(*net.UnixListener), nil
}

// umaskMu serialises the umask change below: umask is per process, so two
// Listen calls must not interleave. Other goroutines creating files in that
// instant would be affected too, which is why it is held only around bind.
var umaskMu sync.Mutex

// resolveUID turns a Principal into a uid: empty is this process's own.
func resolveUID(principal string) (uint32, error) {
	if principal == "" {
		return uint32(euid()), nil
	}
	if n, err := strconv.ParseUint(principal, 10, 32); err == nil {
		return uint32(n), nil
	}
	u, err := fsys.lookup(principal)
	if err != nil {
		return 0, fmt.Errorf("%w: %q: %v", ErrInvalidPrincipal, principal, err)
	}
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: %q has uid %q", ErrInvalidPrincipal, principal, u.Uid)
	}
	return uint32(n), nil
}

type unixListener struct {
	*net.UnixListener
	uid uint32
}

func (l *unixListener) check(c net.Conn) error { return checkUID(c, l.uid) }

// checkUID admits c only when the kernel names its peer and the uid is want.
func checkUID(c net.Conn, want uint32) error {
	cr, err := peerCred(c)
	if err != nil {
		return &RefusedError{Reason: ErrUnidentified, Want: fmt.Sprintf("uid %d", want), Err: err}
	}
	if cr.UID != want {
		return &RefusedError{Reason: ErrWrongPeer, Got: fmt.Sprintf("uid %d", cr.UID), Want: fmt.Sprintf("uid %d", want)}
	}
	return nil
}

func authorize(c net.Conn, opt Options) error {
	uid, err := resolveUID(opt.Principal)
	if err != nil {
		return err
	}
	return checkUID(c, uid)
}

func listen(addr string, opt Options) (checker, error) {
	uid, err := resolveUID(opt.Principal)
	if err != nil {
		return nil, err
	}
	if uid != uint32(euid()) && euid() != 0 {
		return nil, fmt.Errorf("%w: serving uid %d from uid %d needs root, to give it the directory", ErrInvalidPrincipal, uid, euid())
	}
	if !filepath.IsAbs(addr) {
		return nil, fmt.Errorf("%w: %q is not an absolute path", ErrUnsafePath, addr)
	}
	dir := filepath.Dir(addr)
	if err := ensureDir(dir, uid); err != nil {
		return nil, err
	}
	if err := clearStale(addr, uid); err != nil {
		return nil, err
	}
	ul, err := fsys.bind(addr)
	if err != nil {
		return nil, err
	}
	if uid != uint32(euid()) {
		if err := fsys.lchown(addr, int(uid), -1); err != nil {
			ul.Close()
			return nil, fmt.Errorf("giving the socket to uid %d: %w", uid, err)
		}
	}
	// Read back: a mode that was asked for is not one that holds.
	if err := checkSocket(addr, uid); err != nil {
		ul.Close()
		return nil, err
	}
	return &unixListener{UnixListener: ul, uid: uid}, nil
}

// ensureDir makes dir a real directory, mode exactly 0700, owned by uid. A
// directory that exists and is anything else is refused. Every test is made on
// a descriptor opened O_NOFOLLOW|O_DIRECTORY, so a name swapped for a symbolic
// link after the check changes nothing.
func ensureDir(dir string, uid uint32) error {
	created := false
	if _, err := fsys.lstat(dir); errors.Is(err, os.ErrNotExist) {
		if err := syscall.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("creating %s: %w", dir, err)
		}
		created = true
	} else if err != nil {
		return fmt.Errorf("examining %s: %w", dir, err)
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%w: %s must be a real directory, not a symbolic link or a file: %v", ErrUnsafePath, dir, err)
	}
	defer syscall.Close(fd)
	if created {
		if err := fsys.fchmod(fd, 0o700); err != nil { // whatever the umask was
			return fmt.Errorf("setting the mode of %s: %w", dir, err)
		}
		if uid != uint32(euid()) {
			if err := fsys.fchown(fd, int(uid), -1); err != nil {
				return fmt.Errorf("giving %s to uid %d: %w", dir, uid, err)
			}
		}
	}
	var st syscall.Stat_t
	if err := fsys.fstat(fd, &st); err != nil {
		return fmt.Errorf("examining %s: %w", dir, err)
	}
	if st.Uid != uid || st.Mode&0o7777 != 0o700 {
		return fmt.Errorf("%w: %s is owned by uid %d with mode %04o, not uid %d with mode 0700", ErrUnsafePath, dir, st.Uid, st.Mode&0o7777, uid)
	}
	return nil
}

// clearStale removes a socket left by a dead listener, and refuses an address
// where a live one answers or where something other than a socket sits.
func clearStale(addr string, uid uint32) error {
	fi, err := fsys.lstat(addr)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode().Type() != os.ModeSocket {
		return fmt.Errorf("%w: %s exists and is not a socket", ErrUnsafePath, addr)
	}
	if c, err := net.Dial("unix", addr); err == nil {
		c.Close()
		return fmt.Errorf("%w: %s", ErrInUse, addr)
	}
	return os.Remove(addr)
}

func checkSocket(addr string, uid uint32) error {
	fi, err := fsys.lstat(addr)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || fi.Mode().Type() != os.ModeSocket || fi.Mode().Perm() != 0o600 || st.Uid != uid {
		return fmt.Errorf("%w: %s is not a socket of mode 0600 owned by uid %d", ErrUnsafePath, addr, uid)
	}
	return nil
}

// Dial connects to a listener made by Listen. The server's own identity is
// checked too: it must run as this process's uid or as root, so a socket
// planted by a third account at a name both expect is not talked to.
func Dial(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", addr)
	if err != nil {
		return nil, err
	}
	cr, err := dialPeerCred(c)
	if err != nil {
		c.Close()
		return nil, &RefusedError{Reason: ErrUnidentified, Want: "this uid or root", Err: err}
	}
	if cr.UID != uint32(euid()) && cr.UID != 0 {
		c.Close()
		return nil, &RefusedError{Reason: ErrWrongPeer, Got: fmt.Sprintf("uid %d", cr.UID), Want: fmt.Sprintf("uid %d or root", euid())}
	}
	return c, nil
}
