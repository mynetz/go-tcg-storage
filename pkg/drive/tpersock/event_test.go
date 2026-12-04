// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tpersock

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

// goldenSnapshot is a SNAPSHOT with an active shadow MBR and two ranges,
// written field by field from the layouts in the documentation of
// Snapshot and Range.
var goldenSnapshot = []byte{
	0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // Generation: 0x0102030405060708
	0x02, 0x00, 0x00, 0x00, // number of Ranges: 2
	0x01, 0x00, 0x00, 0x00, // MBRFlags: SHADOW_ACTIVE
	0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // MBRSize: 32 MiB

	// Range 0, the Global range, locked for reads and writes.
	0x00, 0x00, 0x00, 0x00, // Index: 0
	0x0F, 0x00, 0x00, 0x00, // Flags: READ_LOCK_ENABLED, WRITE_LOCK_ENABLED, READ_LOCKED, WRITE_LOCKED
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // SLBA
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // NLB

	// Range 1, read lock enabled and write locked, which denies no
	// access. Exchanging any two lock bits changes its flags.
	0x01, 0x00, 0x00, 0x00, // Index: 1
	0x09, 0x00, 0x00, 0x00, // Flags: READ_LOCK_ENABLED, WRITE_LOCKED
	0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // SLBA: 0x100
	0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // NLB: 0x200
}

// goldenSnapshotValue is the event that goldenSnapshot encodes.
var goldenSnapshotValue = Snapshot{
	Generation: 0x0102030405060708,
	MBRFlags:   0x01,
	MBRSize:    32 << 20,
	Ranges: []Range{
		{Index: 0, Flags: RangeReadLockEnabled | RangeWriteLockEnabled | RangeReadLocked | RangeWriteLocked},
		{Index: 1, Flags: RangeReadLockEnabled | RangeWriteLocked, SLBA: 0x100, NLB: 0x200},
	},
}

// TestSnapshotGolden encodes and decodes the golden SNAPSHOT.
func TestSnapshotGolden(t *testing.T) {
	got, err := goldenSnapshotValue.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if !bytes.Equal(got, goldenSnapshot) {
		t.Errorf("MarshalBinary =\n% x\nwant\n% x", got, goldenSnapshot)
	}
	var m Snapshot
	if err := m.UnmarshalBinary(goldenSnapshot); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	if !reflect.DeepEqual(m, goldenSnapshotValue) {
		t.Errorf("UnmarshalBinary = %+v, want %+v", m, goldenSnapshotValue)
	}
}

// TestSnapshotErrors covers SNAPSHOT payloads that cannot be decoded.
func TestSnapshotErrors(t *testing.T) {
	more := bytes.Clone(goldenSnapshot)
	more[8] = 3
	swapped := bytes.Clone(goldenSnapshot)
	swapped[24], swapped[48] = 1, 0
	tests := []struct {
		name string
		b    []byte
	}{
		{name: "shorter than the fixed part", b: goldenSnapshot[:snapshotSize-1]},
		{name: "entry cut short", b: goldenSnapshot[:len(goldenSnapshot)-1]},
		{name: "more ranges than entries", b: more},
		{name: "extra bytes", b: append(bytes.Clone(goldenSnapshot), 0)},
		{name: "out of index order", b: swapped},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var m Snapshot
			if err := m.UnmarshalBinary(tc.b); !errors.Is(err, ErrProtocol) {
				t.Errorf("UnmarshalBinary error = %v, want %v", err, ErrProtocol)
			}
		})
	}
}

// TestSnapshotMarshalOutOfOrder checks that a snapshot whose ranges are
// out of index order is not encoded.
func TestSnapshotMarshalOutOfOrder(t *testing.T) {
	m := Snapshot{Ranges: []Range{{Index: 1}}}
	if _, err := m.MarshalBinary(); !errors.Is(err, ErrProtocol) {
		t.Errorf("MarshalBinary error = %v, want %v", err, ErrProtocol)
	}
}

// TestGeneration reads the generation of an event.
func TestGeneration(t *testing.T) {
	g, err := Generation(goldenSnapshot)
	if err != nil || g != goldenSnapshotValue.Generation {
		t.Errorf("Generation = %#x, %v, want %#x", g, err, goldenSnapshotValue.Generation)
	}
	if _, err := Generation(goldenSnapshot[:generationSize-1]); !errors.Is(err, ErrProtocol) {
		t.Errorf("Generation of 7 bytes: error = %v, want %v", err, ErrProtocol)
	}
}
