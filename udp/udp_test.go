/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package udp

import (
	"github.com/encodeous/amide-io/mem"
	"testing"
)

func TestPrettyName(t *testing.T) {
	var (
		recvFunc ReceiveFunc = func(c *mem.PoolCache, bufs []mem.Buf, eps []Endpoint) (n int, err error) { return }
	)

	const want = "TestPrettyName"

	t.Run("ReceiveFunc.PrettyName", func(t *testing.T) {
		if got := recvFunc.PrettyName(); got != want {
			t.Errorf("PrettyName() = %v, want %v", got, want)
		}
	})
}

func TestSocketReceiveFuncNames(t *testing.T) {
	sock := NewSocket()
	v4, v6, _, err := sock.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	want := []string{"v4", "v6"}
	for i, fn := range []ReceiveFunc{v4, v6} {
		if got := fn.PrettyName(); got != want[i] {
			t.Errorf("receive func %d is named %q, want %q", i, got, want[i])
		}
	}
}
