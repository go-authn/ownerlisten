// SPDX-License-Identifier: BSD-3-Clause

//go:build !unix && !windows

package ownerlisten

import (
	"context"
	"net"
)

func listen(string, Options) (checker, error) { return nil, ErrUnsupported }

func authorize(net.Conn, Options) error { return ErrUnsupported }

// Dial is not supported on this operating system.
func Dial(context.Context, string) (net.Conn, error) { return nil, ErrUnsupported }
