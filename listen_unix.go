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
	lstat    func(string) (os.FileInfo, error) // the directory and the address
	lstatAnc func(string) (os.FileInfo, error) // the ancestors of the directory
	fchmod   func(fd int, mode uint32) error
	fstat    func(fd int, st *syscall.Stat_t) error
	chmod    func(path string, mode uint32) error
	lchown   func(path string, uid, gid int) error
	bind     func(addr string) (*net.UnixListener, error)
	lookup   func(name string) (*user.User, error)
}{
	lstat:    os.Lstat,
	lstatAnc: os.Lstat,
	fchmod:   syscall.Fchmod,
	fstat:    syscall.Fstat,
	chmod:    syscall.Chmod,
	lchown:   os.Lchown,
	bind:     bind,
	lookup:   user.Lookup,
}

// bind makes the socket. It changes no process-wide state (no umask): the
// socket is born with whatever mode the umask leaves, inside a directory
// nobody else can enter, and Listen sets it to 0600 before anyone could.
func bind(addr string) (*net.UnixListener, error) {
	ln, err := net.Listen("unix", addr)
	if err != nil {
		return nil, err
	}
	return ln.(*net.UnixListener), nil
}

// noUID is the value (uid_t)-1, which the system calls read as "leave the owner
// alone": it is never a principal.
const noUID = ^uint32(0)

// parseUID reads a uid: decimal, 32 bits, and not (uid_t)-1.
func parseUID(s string) (uint32, error) {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, err
	}
	if uint32(n) == noUID {
		return 0, fmt.Errorf("uid %s is the \"no owner\" value", s)
	}
	return uint32(n), nil
}

// resolveUID turns a Principal into a uid: empty is this process's own. A
// string of decimal digits is ALWAYS a uid, never looked up as a user name.
func resolveUID(principal string) (uint32, error) {
	if principal == "" {
		return uint32(euid()), nil
	}
	if isDecimal(principal) {
		n, err := parseUID(principal)
		if err != nil {
			return 0, fmt.Errorf("%w: %q: %v", ErrInvalidPrincipal, principal, err)
		}
		return n, nil
	}
	u, err := fsys.lookup(principal)
	if err != nil {
		return 0, fmt.Errorf("%w: %q: %v", ErrInvalidPrincipal, principal, err)
	}
	n, err := parseUID(u.Uid)
	if err != nil {
		return 0, fmt.Errorf("%w: %q has uid %q", ErrInvalidPrincipal, principal, u.Uid)
	}
	return n, nil
}

func isDecimal(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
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
		return nil, fmt.Errorf("%w: serving uid %d from uid %d needs root, to give it the socket", ErrInvalidPrincipal, uid, euid())
	}
	if !filepath.IsAbs(addr) {
		return nil, fmt.Errorf("%w: %q is not an absolute path", ErrUnsafePath, addr)
	}
	// The directory the socket lives in is looked at through its resolved
	// parent: every ancestor must be one that nobody but root and this process
	// can rename entries in.
	dir := filepath.Dir(addr)
	parent, err := filepath.EvalSymlinks(filepath.Dir(dir))
	if err != nil {
		return nil, fmt.Errorf("creating %s: %w", dir, err)
	}
	if err := checkAncestors(parent); err != nil {
		return nil, err
	}
	dir = filepath.Join(parent, filepath.Base(dir))
	addr = filepath.Join(dir, filepath.Base(addr))

	// The directory belongs to THIS process, never to the principal. When the
	// principal is another account, only the socket is given to it: the
	// principal can traverse the directory (0711) and connect, and can neither
	// list it nor rename or remove anything in it, so nothing this function
	// does by path inside it can be redirected by the principal. Between
	// creation and the last step the directory is 0700 and nobody else can even
	// enter it.
	serving := uid != uint32(euid())
	fd, perm, err := ensureDir(dir, serving)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	// A live listener is looked for before the directory is closed again.
	if err := clearStale(addr); err != nil {
		return nil, err
	}
	if perm != 0o700 { // left open (0711) by an earlier run
		if err := fsys.fchmod(fd, 0o700); err != nil {
			return nil, fmt.Errorf("setting the mode of %s: %w", dir, err)
		}
	}
	ul, err := fsys.bind(addr)
	if err != nil {
		return nil, err
	}
	if err := fsys.chmod(addr, 0o600); err != nil {
		ul.Close()
		return nil, fmt.Errorf("setting the mode of %s: %w", addr, err)
	}
	if serving {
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
	if serving {
		// Last: from here the principal can reach the socket.
		if err := fsys.fchmod(fd, 0o711); err != nil {
			ul.Close()
			return nil, fmt.Errorf("opening %s to uid %d: %w", dir, uid, err)
		}
	}
	return &unixListener{UnixListener: ul, uid: uid}, nil
}

// checkAncestors refuses a parent chain in which somebody else could rename or
// replace an entry: every directory from p up to the root must be owned by
// root or by this process's real user, and must not be writable by group or
// others (a sticky directory, like /tmp, only lets an owner touch its own
// entries and is accepted). p must already be free of symbolic links.
func checkAncestors(p string) error {
	for {
		fi, err := fsys.lstatAnc(p)
		if err != nil {
			return fmt.Errorf("examining %s: %w", p, err)
		}
		if !fi.IsDir() {
			return fmt.Errorf("examining %s: %w", p, syscall.ENOTDIR)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("%w: %s has no owner information", ErrUnsafePath, p)
		}
		if st.Uid != 0 && st.Uid != uint32(os.Geteuid()) {
			return fmt.Errorf("%w: %s, above the socket directory, is owned by uid %d", ErrUnsafePath, p, st.Uid)
		}
		if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("%w: %s, above the socket directory, can be written by others (mode %04o)", ErrUnsafePath, p, fi.Mode().Perm())
		}
		up := filepath.Dir(p)
		if up == p {
			return nil
		}
		p = up
	}
}

// ensureDir makes dir a real directory owned by this process and returns a
// descriptor on it, which the caller closes. A directory that exists must be
// owned by this process and be mode 0700 (or 0711 when serving another uid,
// the state this package leaves it in): anything else, in particular a
// directory somebody else made, is refused and left exactly as it is. A
// directory is adopted only when THIS call created it (Mkdir succeeded); one
// that appeared in between (EEXIST) is judged like any other. On return the
// directory is mode 0700. Every test is made on a descriptor opened
// O_NOFOLLOW|O_DIRECTORY, so a name swapped for a symbolic link after the
// check changes nothing.
func ensureDir(dir string, serving bool) (int, uint32, error) {
	created := false
	if _, err := fsys.lstat(dir); errors.Is(err, os.ErrNotExist) {
		switch err := syscall.Mkdir(dir, 0o700); {
		case err == nil:
			created = true
		case errors.Is(err, os.ErrExist): // not ours: judged below
		default:
			return -1, 0, fmt.Errorf("creating %s: %w", dir, err)
		}
	} else if err != nil {
		return -1, 0, fmt.Errorf("examining %s: %w", dir, err)
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, 0, fmt.Errorf("%w: %s must be a real directory, not a symbolic link or a file: %v", ErrUnsafePath, dir, err)
	}
	var st syscall.Stat_t
	if err := fsys.fstat(fd, &st); err != nil {
		syscall.Close(fd)
		return -1, 0, fmt.Errorf("examining %s: %w", dir, err)
	}
	perm := uint32(st.Mode) & 0o7777
	if st.Uid != uint32(euid()) || (!created && perm != 0o700 && !(serving && perm == 0o711)) {
		syscall.Close(fd)
		return -1, 0, fmt.Errorf("%w: %s is owned by uid %d with mode %04o, not by this process (uid %d) with mode 0700", ErrUnsafePath, dir, st.Uid, perm, euid())
	}
	if created { // whatever the umask was
		if err := fsys.fchmod(fd, 0o700); err != nil {
			syscall.Close(fd)
			return -1, 0, fmt.Errorf("setting the mode of %s: %w", dir, err)
		}
		perm = 0o700
	}
	return fd, perm, nil
}

// clearStale removes a socket left by a dead listener, and refuses an address
// where a live one answers or where something other than a socket sits.
func clearStale(addr string) error {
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
