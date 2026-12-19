// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package ownerlisten

import (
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
		{"fchmod", func() { fsys.fchmod = func(int, uint32) error { return errBoom } }, "setting the mode"},
		{"fstat", func() { fsys.fstat = func(int, *syscall.Stat_t) error { return errBoom } }, "examining"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			swapFS(t)
			tc.setup()
			_, err := Listen(filepath.Join(d, strings.ReplaceAll(tc.name, " ", "-"), "sock"), Options{})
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
	_, err := Listen(filepath.Join(d, "s", strings.Repeat("x", 200)), Options{})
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
	_, err := Listen(filepath.Join(d, "no", "such", "sock"), Options{})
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

func TestLookupFailures(t *testing.T) {
	d := shortDir(t)
	swapFS(t)
	euid = func() int { return 1000 } // not root, whoever runs the test
	fsys.lookup = func(string) (*user.User, error) { return nil, errBoom }
	_, err := Listen(filepath.Join(d, "a", "sock"), Options{Principal: "carol"})
	if !errors.Is(err, ErrInvalidPrincipal) || !strings.Contains(err.Error(), errBoom.Error()) {
		t.Fatalf("lookup failure: %v", err)
	}
	fsys.lookup = func(string) (*user.User, error) { return &user.User{Uid: "not-a-number"}, nil }
	_, err = Listen(filepath.Join(d, "a", "sock"), Options{Principal: "carol"})
	if !errors.Is(err, ErrInvalidPrincipal) || !strings.Contains(err.Error(), "not-a-number") {
		t.Fatalf("non-numeric uid: %v", err)
	}
	fsys.lookup = func(string) (*user.User, error) { return &user.User{Uid: "4242"}, nil }
	if _, err := Listen(filepath.Join(d, "a", "sock"), Options{Principal: "carol"}); !errors.Is(err, ErrInvalidPrincipal) || !strings.Contains(err.Error(), "needs root") {
		t.Fatalf("uid of a named user, not root: %v", err)
	}
}

// TestServingAnotherUID plays root: the ownership calls are recorded and
// not made, and the file system answers as if they had been.
func TestServingAnotherUID(t *testing.T) {
	d := shortDir(t)
	swapFS(t)
	target := os.Geteuid() + 4242
	euid = func() int { return 0 }
	var chowned []string
	fsys.fchown = func(fd, uid, gid int) error { chowned = append(chowned, "dir"); return nil }
	fsys.lchown = func(p string, uid, gid int) error {
		if uid != target {
			t.Errorf("socket given to uid %d", uid)
		}
		chowned = append(chowned, "socket")
		return nil
	}
	realFstat, realLstat := fsys.fstat, fsys.lstat
	fsys.fstat = func(fd int, st *syscall.Stat_t) error {
		err := realFstat(fd, st)
		st.Uid = uint32(target)
		return err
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
	ln, err := Listen(filepath.Join(d, "o", "sock"), Options{Principal: itoa(target)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if len(chowned) != 2 || chowned[0] != "dir" || chowned[1] != "socket" {
		t.Errorf("ownership calls = %v", chowned)
	}
	// The same directory, now existing: no new chown of it, same answer.
	ln.Close()
	chowned = nil
	ln2, err := Listen(filepath.Join(d, "o", "sock"), Options{Principal: itoa(target)})
	if err != nil {
		t.Fatal(err)
	}
	ln2.Close()
	if len(chowned) != 1 || chowned[0] != "socket" {
		t.Errorf("second listen: ownership calls = %v", chowned)
	}

	// Failures of the two ownership calls.
	fsys.lchown = func(string, int, int) error { return errBoom }
	if _, err := Listen(filepath.Join(d, "o", "sock"), Options{Principal: itoa(target)}); !errors.Is(err, errBoom) || !strings.Contains(err.Error(), "giving the socket") {
		t.Errorf("lchown failure: %v", err)
	}
	fsys.fchown = func(int, int, int) error { return errBoom }
	fsys.lchown = func(string, int, int) error { return nil }
	if _, err := Listen(filepath.Join(d, "o2", "sock"), Options{Principal: itoa(target)}); !errors.Is(err, errBoom) || strings.Contains(err.Error(), "giving the socket") || !strings.Contains(err.Error(), "giving") {
		t.Errorf("fchown failure: %v", err)
	}
}

func TestReadBackOfTheSocket(t *testing.T) {
	d := shortDir(t)
	t.Run("mode that does not hold", func(t *testing.T) {
		swapFS(t)
		fsys.bind = func(addr string) (*net.UnixListener, error) {
			ln, err := bind(addr)
			if err == nil {
				err = os.Chmod(addr, 0o666)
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
