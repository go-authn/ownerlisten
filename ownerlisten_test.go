// SPDX-License-Identifier: BSD-3-Clause

package ownerlisten

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestRefusedErrorIs(t *testing.T) {
	wrong := &RefusedError{Reason: ErrWrongPeer, Got: "x", Want: "y"}
	for _, target := range []error{ErrRefused, ErrWrongPeer} {
		if !errors.Is(wrong, target) {
			t.Errorf("wrong peer is not %v", target)
		}
	}
	if errors.Is(wrong, ErrUnidentified) {
		t.Error("a wrong peer is not an unidentified one")
	}
	cause := errors.New("no answer")
	un := &RefusedError{Reason: ErrUnidentified, Want: "y", Err: cause}
	for _, target := range []error{ErrRefused, ErrUnidentified, cause} {
		if !errors.Is(un, target) {
			t.Errorf("unidentified is not %v", target)
		}
	}
	if errors.Is(un, ErrWrongPeer) {
		t.Error("an unidentified peer is not a wrong one")
	}
	if wrong.Error() == "" || un.Error() == "" || wrong.Error() == un.Error() {
		t.Errorf("messages: %q / %q", wrong.Error(), un.Error())
	}
}

// echoOnce accepts one connection and echoes what it reads, reporting the
// accept error. It is the server half of the round trips below.
func serveOne(t *testing.T, ln net.Listener) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil {
			done <- err
			return
		}
		_, err = c.Write(buf)
		done <- err
	}()
	return done
}

func roundTrip(t *testing.T, addr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello" {
		t.Fatalf("echo = %q, %v", got, err)
	}
}

// refusals collects what OnRefuse is told.
func refusals() (func(error), <-chan error) {
	ch := make(chan error, 8)
	return func(err error) { ch <- err }, ch
}

func waitRefusal(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("no refusal reported")
		return nil
	}
}
