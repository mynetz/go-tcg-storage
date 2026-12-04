// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package locking

import (
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/table"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// TestNewRange builds ranges from rows of the Locking table. The UID that
// Next returned names a range, whether Get left out the UID column, as on
// a Pyrite drive whose ACE for the Global Range does not grant it, or
// returned another UID.
//
// Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37; §4.3.5.2, Table 42.
func TestNewRange(t *testing.T) {
	l := &LockingSP{}
	enabled, locked := true, false
	start, length := uint64(0), uint64(0)
	pyrite := &table.LockingRow{
		RangeStart: &start, RangeLength: &length,
		ReadLockEnabled: &enabled, WriteLockEnabled: &enabled, ReadLocked: &locked, WriteLocked: &locked,
	}
	r := newRange(l, uid.GlobalRangeRowUID, pyrite)
	if r.l != l || r.UID != uid.GlobalRangeRowUID || !r.isGlobal ||
		!r.ReadLockEnabled || !r.WriteLockEnabled || r.ReadLocked || r.WriteLocked {
		t.Errorf("newRange(Global Range) = %+v, want the Global Range, unlocked with locking enabled", r)
	}
	other := uid.RowUID{0x00, 0x00, 0x08, 0x02, 0x00, 0x03, 0x00, 0x01}
	if r := newRange(l, other, &table.LockingRow{UID: uid.GlobalRangeRowUID}); r.UID != other || r.isGlobal {
		t.Errorf("newRange(% x) = %+v, want that range", other, r)
	}
}
