// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package ownerlisten

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// These tests need a real root: nothing is faked. They are skipped for any
// other user, and run by the "root" lane of the CI (the compiled test binary
// under sudo). Two accounts that exist on a stock Linux system stand for the
// principal (65534, "nobody") and a stranger (65533).
const (
	rootPrincipal = 65534
	rootStranger  = 65533
)

// runAs starts this test binary as uid, in helper mode, and returns what it
// printed. The helper acts only when OL_HELPER is set.
func runAs(t *testing.T, uid uint32, mode, addr string) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestRootHelper$", "-test.v")
	cmd.Dir = "/"
	cmd.Env = append(os.Environ(), "OL_HELPER="+mode, "OL_ADDR="+addr)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	out, err := cmd.CombinedOutput()
	if err != nil && !strings.Contains(string(out), "RESULT:") {
		t.Fatalf("helper %s as %d: %v\n%s", mode, uid, err, out)
	}
	return string(out)
}

// TestRootHelper is the other process: it is not a test when OL_HELPER is
// unset.
func TestRootHelper(t *testing.T) {
	mode, addr := os.Getenv("OL_HELPER"), os.Getenv("OL_ADDR")
	if mode == "" {
		t.Skip("helper of TestRealRootServesAnotherAccount")
	}
	dir := filepath.Dir(addr)
	switch mode {
	case "dial":
		c, err := Dial(context.Background(), addr)
		if err != nil {
			t.Logf("RESULT:denied %v", err)
			return
		}
		defer c.Close()
		b := make([]byte, 5)
		if n, _ := c.Read(b); string(b[:n]) == "hello" {
			t.Log("RESULT:served")
		} else {
			t.Logf("RESULT:silent %q", b[:n])
		}
	case "tamper":
		// Everything an account that owns the socket might try to do to the
		// directory it passes through: all of it must be refused.
		var done []string
		try := func(what string, err error) {
			if err == nil {
				done = append(done, what)
			}
		}
		_, err := os.ReadDir(dir)
		try("list", err)
		try("rename", os.Rename(addr, addr+".x"))
		try("remove", os.Remove(addr))
		try("create", os.WriteFile(filepath.Join(dir, "evil"), nil, 0o600))
		try("mkdir", os.Mkdir(filepath.Join(dir, "evil"), 0o700))
		try("chmod", os.Chmod(dir, 0o777))
		try("rename the directory", os.Rename(dir, dir+".x"))
		if len(done) == 0 {
			t.Log("RESULT:contained")
		} else {
			t.Logf("RESULT:escaped %v", done)
		}
	}
}

func TestRealRootServesAnotherAccount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root; the CI runs it under sudo")
	}
	base := shortDir(t)
	if err := os.Chmod(base, 0o755); err != nil { // the principal must be able to walk down to it
		t.Fatal(err)
	}
	addr := filepath.Join(base, "run", "sock")
	ln := listenOK(t, addr, Options{Principal: itoa(rootPrincipal)})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hello"))
			c.Close()
		}
	}()

	di, _ := os.Stat(filepath.Dir(addr))
	if st := di.Sys().(*syscall.Stat_t); st.Uid != 0 || di.Mode().Perm() != 0o711 {
		t.Errorf("directory: owner %d mode %v, want root and 0711", st.Uid, di.Mode().Perm())
	}
	si, _ := os.Lstat(addr)
	if st := si.Sys().(*syscall.Stat_t); st.Uid != rootPrincipal || si.Mode().Perm() != 0o600 {
		t.Errorf("socket: owner %d mode %v, want %d and 0600", st.Uid, si.Mode().Perm(), rootPrincipal)
	}

	if out := runAs(t, rootPrincipal, "dial", addr); !strings.Contains(out, "RESULT:served") {
		t.Errorf("the principal was not served:\n%s", out)
	}
	if out := runAs(t, rootStranger, "dial", addr); !strings.Contains(out, "RESULT:denied") {
		t.Errorf("a stranger reached the socket:\n%s", out)
	}
	if out := runAs(t, rootPrincipal, "tamper", addr); !strings.Contains(out, "RESULT:contained") {
		t.Errorf("the principal changed what root works in:\n%s", out)
	}
	// And it still serves after all that.
	if out := runAs(t, rootPrincipal, "dial", addr); !strings.Contains(out, "RESULT:served") {
		t.Errorf("not served after the tampering attempts:\n%s", out)
	}
}

// A directory the principal owns is refused by root too, whatever its mode.
func TestRealRootRefusesTheirDirectory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root; the CI runs it under sudo")
	}
	base := shortDir(t)
	dir := filepath.Join(base, "mine")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, rootPrincipal, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(filepath.Join(dir, "sock"), Options{Principal: itoa(rootPrincipal)}); err == nil {
		t.Fatal("root adopted a directory owned by the principal")
	}
}
