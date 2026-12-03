//go:build !windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package udp

// NewSocket returns a Socket for this platform.
func NewSocket() Socket { return newSocket() }
