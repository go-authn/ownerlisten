// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package ownerlisten

import (
	"context"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

var errBoom = errors.New("injected failure")

func itoa(n int) string { return strconv.Itoa(n) }

// tryListen is Listen, with a panic turned into a failed assertion: a guard
// that is only held by a crash further down is not held by a test.
func tryListen(t *testing.T, addr string, opt Options) (ln net.Listener, err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("Listen(%q) crashed instead of returning an error: %v", addr, r)
			ln, err = nil, errors.New("crashed")
		}
	}()
	return Listen(addr, opt)
}

// tryDial is Dial, with a panic turned into a failed assertion.
func tryDial(t *testing.T, addr string) (c net.Conn, err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("Dial(%q) crashed instead of returning an error: %v", addr, r)
			c, err = nil, errors.New("crashed")
		}
	}()
	return Dial(context.Background(), addr)
}

// A listener that was closed answers Accept with an error, not a connection.
func TestAcceptOfAClosedListenerFails(t *testing.T) {
	ln := listenOK(t, filepath.Join(shortDir(t), "c", "sock"), Options{})
	ln.Close()
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("Accept crashed instead of returning an error: %v", r)
			}
		}()
		if c, err := ln.Accept(); err == nil || c != nil {
			t.Errorf("Accept = %v, %v", c, err)
		}
	}()
}

// The walk up the parent chain ends at the root. A walk that never ends would
// keep asking about "/" for ever: the stub answers with an error after a few
// hundred questions, so the failure is an assertion and not a hang.
func TestAncestorWalkEnds(t *testing.T) {
	d := shortDir(t)
	swapFS(t)
	asked := 0
	fsys.lstatAnc = func(p string) (os.FileInfo, error) {
		if asked++; asked > 500 {
			return nil, errors.New("the walk does not end")
		}
		return os.Lstat(p)
	}
	ln, err := tryListen(t, filepath.Join(d, "w", "sock"), Options{})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	ln.Close()
	if asked < 2 || asked > 100 {
		t.Errorf("%d directories examined", asked)
	}
}

// swapFS restores the system-call seams when the test ends. Tests that use it
// call Listen synchronously and start no goroutine that reads the seams.
func swapFS(t *testing.T) {
	t.Helper()
	saved, savedEuid := fsys, euid
	t.Cleanup(func() { fsys, euid = saved, savedEuid })
}

// fakeInfo is a FileInfo whose Sys() is replaced.
type fakeInfo struct {
	os.FileInfo
	sys any
}

func (f fakeInfo) Sys() any { return f.sys }

// failLstatOn makes the n-th call of lstat fail (1 = the directory check,
// 2 = the stale-socket check, 3 = the read-back of the new socket).
func failLstatOn(n int) {
	calls := 0
	real := fsys.lstat
	fsys.lstat = func(p string) (os.FileInfo, error) {
		calls++
		if calls == n {
			return nil, errBoom
		}
		return real(p)
	}
}

func TestSystemCallFailuresAreReturnedNotSwallowed(t *testing.T) {
	d := shortDir(t)
	for _, tc := range []struct {
		name  string
		setup func()
		want  string // a fragment of the message: the right guard said it
	}{
		{"lstat of the directory", func() { failLstatOn(1) }, "examining"},
		{"lstat of the address", func() { failLstatOn(2) }, ""},
		{"lstat of the new socket", func() { failLstatOn(3) }, ""},
		{"chmod of the socket", func() { fsys.chmod = func(string, uint32) error { return errBoom } }, "setting the mode"},
		{"fchmod", func() { fsys.fchmod = func(int, uint32) error { return errBoom } }, "setting the mode"},
		{"fstat", func() { fsys.fstat = func(int, *syscall.Stat_t) error { return errBoom } }, "examining"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			swapFS(t)
			tc.setup()
			_, err := tryListen(t, filepath.Join(d, strings.ReplaceAll(tc.name, " ", "-"), "sock"), Options{})
			if !errors.Is(err, errBoom) {
				t.Fatalf("err = %v", err)
			}
			if errors.Is(err, ErrUnsafePath) {
				t.Errorf("an I/O failure was reported as an unsafe path: %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestBindFailureIsReturned(t *testing.T) {
	d := shortDir(t)
	// A socket path longer than sun_path is refused by bind.
	_, err := tryListen(t, filepath.Join(d, "s", strings.Repeat("x", 200)), Options{})
	if err == nil || errors.Is(err, ErrUnsafePath) {
		t.Fatalf("err = %v", err)
	}
	swapFS(t)
	fsys.bind = func(string) (*net.UnixListener, error) { return nil, errBoom }
	if _, err := Listen(filepath.Join(d, "s2", "sock"), Options{}); err != errBoom {
		t.Fatalf("err = %v, want the bind error as it is", err)
	}
}

func TestMissingParentIsACreationError(t *testing.T) {
	d := shortDir(t)
	_, err := tryListen(t, filepath.Join(d, "no", "such", "sock"), Options{})
	if !errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrUnsafePath) || !strings.Contains(err.Error(), "creating") {
		t.Fatalf("err = %v", err)
	}
}

func TestParentThatIsAFileIsAnExaminationError(t *testing.T) {
	d := shortDir(t)
	f := filepath.Join(d, "file")
	os.WriteFile(f, nil, 0o600)
	_, err := Listen(filepath.Join(f, "sub", "sock"), Options{})
	if !errors.Is(err, syscall.ENOTDIR) || errors.Is(err, ErrUnsafePath) || !strings.Contains(err.Error(), "examining") {
		t.Fatalf("err = %v", err)
	}
}

// The empty string is not a number: a vacuous loop would call it one.
func TestIsDecimal(t *testing.T) {
	for s, want := range map[string]bool{"": false, "0": true, "12": true, "1a": false, "-1": false, " 1": false} {
		if got := isDecimal(s); got != want {
			t.Errorf("isDecimal(%q) = %v", s, got)
		}
	}
}

// A string of digits is a uid, never a user name; (uid_t)-1 is not a
// principal, however it is spelled; and a 32-bit overflow is no uid.
func TestPrincipalSpelling(t *testing.T) {
	swapFS(t)
	fsys.lookup = func(name string) (*user.User, error) {
		t.Errorf("%q was looked up as a name", name)
		return nil, errBoom
	}
	for s, want := range map[string]uint32{"0": 0, "1000": 1000, "4294967294": 4294967294, "007": 7} {
		got, err := resolveUID(s)
		if err != nil || got != want {
			t.Errorf("resolveUID(%q) = %d, %v; want %d", s, got, err, want)
		}
	}
	for _, s := range []string{"4294967295", "4294967296", "99999999999999999999"} {
		if _, err := resolveUID(s); !errors.Is(err, ErrInvalidPrincipal) {
			t.Errorf("resolveUID(%q) = %v, want ErrInvalidPrincipal", s, err)
		}
	}
	fsys.lookup = func(string) (*user.User, error) { return &user.User{Uid: "4294967295"}, nil }
	if _, err := resolveUID("carol"); !errors.Is(err, ErrInvalidPrincipal) {
		t.Errorf("a name that resolves to (uid_t)-1: %v", err)
	}
	fsys.lookup = func(string) (*user.User, error) { return &user.User{Uid: "4242"}, nil }
	for _, name := range []string{"carol", "12a", "-1", " 1", "1 "} {
		if got, err := resolveUID(name); err != nil || got != 4242 {
			t.Errorf("resolveUID(%q) = %d, %v; want a lookup", name, got, err)
		}
	}
	euid = func() int { return 77 }
	if got, err := resolveUID(""); err != nil || got != 77 {
		t.Errorf("empty principal = %d, %v", got, err)
	}
}

func TestLookupFailures(t *testing.T) {
	d := shortDir(t)
	swapFS(t)
	euid = func() int { return 1000 } // not root, whoever runs the test
	fsys.lookup = func(string) (*user.User, error) { return nil, errBoom }
	_, err := tryListen(t, filepath.Join(d, "a", "sock"), Options{Principal: "carol"})
	if !errors.Is(err, ErrInvalidPrincipal) || !strings.Contains(err.Error(), errBoom.Error()) {
		t.Fatalf("lookup failure: %v", err)
	}
	fsys.lookup = func(string) (*user.User, error) { return &user.User{Uid: "not-a-number"}, nil }
	_, err = tryListen(t, filepath.Join(d, "a", "sock"), Options{Principal: "carol"})
	if !errors.Is(err, ErrInvalidPrincipal) || !strings.Contains(err.Error(), "not-a-number") {
		t.Fatalf("non-numeric uid: %v", err)
	}
	fsys.lookup = func(string) (*user.User, error) { return &user.User{Uid: "4242"}, nil }
	if _, err := Listen(filepath.Join(d, "a", "sock"), Options{Principal: "carol"}); !errors.Is(err, ErrInvalidPrincipal) || !strings.Contains(err.Error(), "needs root") {
		t.Fatalf("uid of a named user, not root: %v", err)
	}
}

// playRoot makes the process answer as uid 0: the directory it makes reads as
// owned by uid 0, a socket as owned by target, and the ownership calls are
// recorded and not made. It returns the recorded calls.
func playRoot(t *testing.T, target int) *[]string {
	t.Helper()
	swapFS(t)
	euid = func() int { return 0 }
	calls := new([]string)
	fsys.lchown = func(p string, uid, gid int) error {
		if uid != target {
			t.Errorf("socket given to uid %d", uid)
		}
		*calls = append(*calls, "lchown socket")
		return nil
	}
	realFstat, realLstat, realFchmod := fsys.fstat, fsys.lstat, fsys.fchmod
	fsys.fstat = func(fd int, st *syscall.Stat_t) error {
		err := realFstat(fd, st)
		st.Uid = 0
		return err
	}
	fsys.fchmod = func(fd int, mode uint32) error {
		*calls = append(*calls, "fchmod dir "+strconv.FormatUint(uint64(mode), 8))
		return realFchmod(fd, mode)
	}
	fsys.lstat = func(p string) (os.FileInfo, error) {
		fi, err := realLstat(p)
		if err == nil && fi.Mode().Type() == os.ModeSocket {
			st := *fi.Sys().(*syscall.Stat_t)
			st.Uid = uint32(target)
			return fakeInfo{fi, &st}, nil
		}
		return fi, err
	}
	return calls
}

// TestServingAnotherUID plays root. The directory is never given to the
// principal: only the socket is, inside a directory the principal cannot
// write to, and the directory is opened to it (0711) as the very last step.
func TestServingAnotherUID(t *testing.T) {
	d := shortDir(t)
	target := os.Geteuid() + 4242
	calls := playRoot(t, target)
	dir := filepath.Join(d, "o")
	addr := filepath.Join(dir, "sock")
	realBind := fsys.bind
	fsys.bind = func(a string) (*net.UnixListener, error) {
		if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("directory while binding: %v %v", fi, err)
		}
		return realBind(a)
	}
	ln, err := Listen(addr, Options{Principal: itoa(target)})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(*calls, ","), "fchmod dir 700,lchown socket,fchmod dir 711"; got != want {
		t.Errorf("calls = %q, want %q", got, want)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o711 {
		t.Errorf("directory mode after Listen = %v, want 0711", fi.Mode().Perm())
	}
	// A second listen while the first is live is refused, and leaves the
	// directory open to the principal: it is still being served.
	*calls = nil
	if _, err := Listen(addr, Options{Principal: itoa(target)}); !errors.Is(err, ErrInUse) {
		t.Fatalf("second listen: %v", err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o711 || len(*calls) != 0 {
		t.Errorf("a refused listen touched the live service: mode %v, calls %v", fi.Mode().Perm(), *calls)
	}
	// The same directory once the first listener is gone: closed, then opened.
	ln.Close()
	*calls = nil
	ln2, err := Listen(addr, Options{Principal: itoa(target)})
	if err != nil {
		t.Fatal(err)
	}
	ln2.Close()
	if got, want := strings.Join(*calls, ","), "fchmod dir 700,lchown socket,fchmod dir 711"; got != want {
		t.Errorf("second listen: calls = %q, want %q", got, want)
	}

	// Failures of the calls.
	fsys.lchown = func(string, int, int) error { return errBoom }
	if _, err := Listen(addr, Options{Principal: itoa(target)}); !errors.Is(err, errBoom) || !strings.Contains(err.Error(), "giving the socket") {
		t.Errorf("lchown failure: %v", err)
	}
	fsys.lchown = func(string, int, int) error { return nil }
	realFchmod := fsys.fchmod
	fsys.fchmod = func(fd int, mode uint32) error {
		if mode == 0o711 {
			return errBoom
		}
		return realFchmod(fd, mode)
	}
	if _, err := Listen(addr, Options{Principal: itoa(target)}); !errors.Is(err, errBoom) || !strings.Contains(err.Error(), "opening") {
		t.Errorf("opening the directory: %v", err)
	}
	os.Chmod(dir, 0o711) // as an earlier run leaves it
	fsys.fchmod = func(fd int, mode uint32) error {
		if mode == 0o700 {
			return errBoom
		}
		return realFchmod(fd, mode)
	}
	if _, err := Listen(addr, Options{Principal: itoa(target)}); !errors.Is(err, errBoom) || !strings.Contains(err.Error(), "setting the mode") {
		t.Errorf("closing the directory: %v", err)
	}
}

// The directory must be the daemon's, never the principal's: a directory
// owned by the principal is one the principal can swap entries in.
func TestDirectoryOwnedByThePrincipalIsRefused(t *testing.T) {
	d := shortDir(t)
	target := os.Geteuid() + 4242
	playRoot(t, target)
	realFstat := fsys.fstat
	fsys.fstat = func(fd int, st *syscall.Stat_t) error {
		err := realFstat(fd, st)
		st.Uid = uint32(target)
		return err
	}
	dir := filepath.Join(d, "p")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(filepath.Join(dir, "sock"), Options{Principal: itoa(target)}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "sock")); err == nil {
		t.Error("a socket was made in a directory the principal owns")
	}
}

// A directory that is somebody else's is neither adopted nor repaired, also
// when it appears between the check for it and the Mkdir (EEXIST).
func TestPlantedDirectoryIsNeitherAdoptedNorRepaired(t *testing.T) {
	d := shortDir(t)
	for _, tc := range []struct {
		name  string
		mode  os.FileMode
		owner int // added to the real uid in fstat
	}{
		{"open mode", 0o755, 0},
		{"other owner", 0o700, 1},
		{"other owner and open mode", 0o777, 1},
		{"setuid bit", os.ModeSetuid | 0o700, 0},
		{"sticky bit", os.ModeSticky | 0o700, 0},
		{"setgid bit", os.ModeSetgid | 0o700, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			swapFS(t)
			dir := filepath.Join(d, strings.ReplaceAll(tc.name, " ", "-"))
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, tc.mode); err != nil {
				t.Fatal(err)
			}
			before, _ := os.Stat(dir)
			// The directory "did not exist" when looked for: it was planted
			// before the Mkdir.
			fsys.lstat = func(p string) (os.FileInfo, error) {
				if p == dir {
					return nil, os.ErrNotExist
				}
				return os.Lstat(p)
			}
			realFstat := fsys.fstat
			fsys.fstat = func(fd int, st *syscall.Stat_t) error {
				err := realFstat(fd, st)
				st.Uid += uint32(tc.owner)
				return err
			}
			_, err := Listen(filepath.Join(dir, "sock"), Options{})
			if !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("err = %v", err)
			}
			after, _ := os.Stat(dir)
			if after.Mode() != before.Mode() {
				t.Errorf("the planted directory was repaired: %v -> %v", before.Mode(), after.Mode())
			}
		})
	}
}

// Nobody but root and this user may be able to rename the directory that holds
// the socket directory, or any directory above it.
func TestAncestorsMustBeTrusted(t *testing.T) {
	d := shortDir(t)
	if err := os.MkdirAll(filepath.Join(d, "a", "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	a := filepath.Join(d, "a")
	for _, tc := range []struct {
		name string
		mode os.FileMode
		uid  uint32 // added to the real uid
		ok   bool
	}{
		{"private", 0o700, 0, true},
		{"group writable", 0o770, 0, false},
		{"world writable", 0o702, 0, false},
		{"sticky world writable", os.ModeSticky | 0o777, 0, true},
		{"owned by somebody else", 0o700, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			swapFS(t)
			if err := os.Chmod(a, tc.mode); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(a, 0o700)
			fsys.lstatAnc = func(p string) (os.FileInfo, error) {
				fi, err := lstatBounded(p)
				if err == nil && p == a {
					st := *fi.Sys().(*syscall.Stat_t)
					st.Uid += tc.uid
					return fakeInfo{fi, &st}, nil
				}
				return fi, err
			}
			ln, err := Listen(filepath.Join(a, "b", "sock"), Options{})
			if ln != nil {
				ln.Close()
			}
			switch {
			case tc.ok && err != nil:
				t.Errorf("refused: %v", err)
			case !tc.ok && !errors.Is(err, ErrUnsafePath):
				t.Errorf("err = %v, want ErrUnsafePath", err)
			}
			if !tc.ok {
				if _, err := os.Lstat(filepath.Join(a, "b", "sock")); err == nil {
					t.Error("a socket was made below an untrusted directory")
				}
			}
		})
	}
	t.Run("not a directory", func(t *testing.T) {
		swapFS(t)
		fsys.lstatAnc = func(p string) (os.FileInfo, error) {
			fi, err := lstatBounded(p)
			if err == nil && p == a {
				f := filepath.Join(d, "plain")
				os.WriteFile(f, nil, 0o600)
				return os.Lstat(f)
			}
			return fi, err
		}
		_, err := tryListen(t, filepath.Join(a, "b", "sock"), Options{})
		if !errors.Is(err, syscall.ENOTDIR) || errors.Is(err, ErrUnsafePath) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("no owner information", func(t *testing.T) {
		swapFS(t)
		fsys.lstatAnc = func(p string) (os.FileInfo, error) {
			fi, err := lstatBounded(p)
			if err == nil && p == a {
				return fakeInfo{fi, nil}, nil
			}
			return fi, err
		}
		if _, err := tryListen(t, filepath.Join(a, "b", "sock"), Options{}); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("lstat fails", func(t *testing.T) {
		swapFS(t)
		fsys.lstatAnc = func(p string) (os.FileInfo, error) { return nil, errBoom }
		_, err := tryListen(t, filepath.Join(a, "b", "sock"), Options{})
		if !errors.Is(err, errBoom) || errors.Is(err, ErrUnsafePath) || !strings.Contains(err.Error(), "examining") {
			t.Errorf("err = %v", err)
		}
	})
}

func TestReadBackOfTheSocket(t *testing.T) {
	d := shortDir(t)
	t.Run("mode that does not hold", func(t *testing.T) {
		swapFS(t)
		fsys.chmod = func(string, uint32) error { return nil } // the mode is not set...
		fsys.bind = func(addr string) (*net.UnixListener, error) {
			ln, err := bind(addr)
			if err == nil {
				err = os.Chmod(addr, 0o666) // ...and is not 0600
			}
			return ln, err
		}
		if _, err := Listen(filepath.Join(d, "m", "sock"), Options{}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("owner that does not hold", func(t *testing.T) {
		swapFS(t)
		calls := 0
		real := fsys.lstat
		fsys.lstat = func(p string) (os.FileInfo, error) {
			fi, err := real(p)
			if calls++; calls == 3 {
				st := *fi.Sys().(*syscall.Stat_t)
				st.Uid++
				return fakeInfo{fi, &st}, nil
			}
			return fi, err
		}
		if _, err := Listen(filepath.Join(d, "u", "sock"), Options{}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("no stat structure", func(t *testing.T) {
		swapFS(t)
		calls := 0
		real := fsys.lstat
		fsys.lstat = func(p string) (os.FileInfo, error) {
			fi, err := real(p)
			if calls++; calls == 3 {
				return fakeInfo{fi, nil}, nil
			}
			return fi, err
		}
		if _, err := Listen(filepath.Join(d, "n", "sock"), Options{}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("err = %v", err)
		}
	})
}
