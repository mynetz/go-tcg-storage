// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Events

package tpersock

import (
	"encoding/binary"
	"fmt"
	"math"
)

// generationSize is the size of the generation at the start of every event
// payload, in bytes.
const generationSize = 8

// snapshotSize is the size of the fixed part of a SNAPSHOT payload in
// bytes.
const snapshotSize = 24

// rangeSize is the size of a range entry in bytes.
const rangeSize = 24

// Generation returns the generation of an event.
//
// Parameters:
//   - payload: the payload of an event of any type.
//
// Returns the generation that starts every event payload, or an error
// wrapping ErrProtocol if the payload is shorter than 8 bytes.
//
// SNAPSHOT sets the generation of a connection, and every later event on
// the connection must carry a larger one. A front end that receives an
// event whose generation does not increase treats it as a protocol error.
// Reading the generation needs no knowledge of the event type, so a front
// end can check it for events it does not otherwise interpret.
func Generation(payload []byte) (uint64, error) {
	if len(payload) < generationSize {
		return 0, fmt.Errorf("%w: event of %d bytes has no generation", ErrProtocol, len(payload))
	}
	return binary.LittleEndian.Uint64(payload), nil
}

// Range is the state of one range, as events report it.
//
// The entry is 24 bytes long:
//
//	Offset  Size  Field
//	0       4     Index
//	4       4     Flags
//	8       8     SLBA
//	16      8     NLB
//
// Flags holds four lock bits; the other bits are reserved:
//
//	Bit  Name
//	0    READ_LOCK_ENABLED
//	1    WRITE_LOCK_ENABLED
//	2    READ_LOCKED
//	3    WRITE_LOCKED
//
// A front end denies an access when, for any logical block it addresses,
// the lock-enabled and the locked bit of its direction are both set. A
// logical block covered by a configured range uses that range's state;
// any other logical block uses the Global range. Configured ranges other
// than the Global range do not overlap and lie within the capacity.
type Range struct {
	// Index is the index of the range, less than the number of ranges.
	// Index 0 is the Global range.
	Index uint32
	// Flags holds the lock bits of the range: RangeReadLockEnabled,
	// RangeWriteLockEnabled, RangeReadLocked and RangeWriteLocked.
	Flags uint32
	// SLBA is the first logical block of the range. It is ignored for the
	// Global range.
	SLBA uint64
	// NLB is the number of logical blocks of the range; 0 means the range
	// is not configured. It is ignored for the Global range.
	NLB uint64
}

// The lock bits in the Flags of a Range.
const (
	// RangeReadLockEnabled is READ_LOCK_ENABLED: reads of the range are
	// denied while it is read locked.
	RangeReadLockEnabled uint32 = 1 << 0
	// RangeWriteLockEnabled is WRITE_LOCK_ENABLED: writes to the range
	// are denied while it is write locked.
	RangeWriteLockEnabled uint32 = 1 << 1
	// RangeReadLocked is READ_LOCKED: the range is read locked.
	RangeReadLocked uint32 = 1 << 2
	// RangeWriteLocked is WRITE_LOCKED: the range is write locked.
	RangeWriteLocked uint32 = 1 << 3
)

// Snapshot is the payload of a SNAPSHOT event, which reports the complete
// locking state.
//
// The back end sends it before the HELLO reply, and the front end replaces
// its entire cache with it. The payload is the fixed part followed by the
// range entries:
//
//	Offset  Size     Field
//	0       8        Generation
//	8       4        number of Ranges
//	12      4        MBRFlags
//	16      8        MBRSize
//	24      24 each  Ranges
type Snapshot struct {
	// Generation is the initial generation of the connection.
	Generation uint64
	// MBRFlags holds the state of the shadow MBR: bit 0 SHADOW_ACTIVE.
	// The other bits are reserved.
	MBRFlags uint32
	// MBRSize is the size of the MBR table in bytes, or 0 if the back end
	// does not use the MBR_SHADOW feature.
	MBRSize uint64
	// Ranges are the range entries in index order: entry i describes
	// range i. Their number equals NumRanges of the HELLO reply.
	Ranges []Range
}

// MarshalBinary encodes the SNAPSHOT event payload.
//
// Returns the 24 bytes of the fixed part followed by the range entries,
// or an error wrapping ErrProtocol if the ranges are not in index order or
// too many for the count field.
//
// A snapshot out of index order is rejected instead of written, because
// its receiver would reject it as a protocol error.
func (m Snapshot) MarshalBinary() ([]byte, error) {
	if uint64(len(m.Ranges)) > math.MaxUint32 {
		return nil, fmt.Errorf("%w: SNAPSHOT of %d ranges", ErrProtocol, len(m.Ranges))
	}
	b := make([]byte, snapshotSize, snapshotSize+rangeSize*len(m.Ranges))
	binary.LittleEndian.PutUint64(b[0:8], m.Generation)
	binary.LittleEndian.PutUint32(b[8:12], uint32(len(m.Ranges)))
	binary.LittleEndian.PutUint32(b[12:16], m.MBRFlags)
	binary.LittleEndian.PutUint64(b[16:24], m.MBRSize)
	for i, r := range m.Ranges {
		if uint64(r.Index) != uint64(i) {
			return nil, fmt.Errorf("%w: SNAPSHOT entry %d describes range %d", ErrProtocol, i, r.Index)
		}
		b = binary.LittleEndian.AppendUint32(b, r.Index)
		b = binary.LittleEndian.AppendUint32(b, r.Flags)
		b = binary.LittleEndian.AppendUint64(b, r.SLBA)
		b = binary.LittleEndian.AppendUint64(b, r.NLB)
	}
	return b, nil
}

// UnmarshalBinary decodes a SNAPSHOT event payload.
//
// Parameters:
//   - b: the payload.
//
// Returns nil, or an error wrapping ErrProtocol if b is shorter than the
// fixed part, holds a different number of range entries than its count
// field announces, or lists the ranges out of index order.
//
// Reserved flag bits are kept in the flags fields, not checked, because
// receivers ignore reserved fields.
func (m *Snapshot) UnmarshalBinary(b []byte) error {
	if len(b) < snapshotSize {
		return fmt.Errorf("%w: SNAPSHOT of %d bytes is shorter than %d", ErrProtocol, len(b), snapshotSize)
	}
	n := binary.LittleEndian.Uint32(b[8:12])
	if uint64(len(b)) != snapshotSize+rangeSize*uint64(n) {
		return fmt.Errorf("%w: SNAPSHOT announces %d ranges in %d bytes", ErrProtocol, n, len(b))
	}
	ranges := make([]Range, n)
	for i := range ranges {
		e := b[snapshotSize+rangeSize*i:]
		ranges[i] = Range{
			Index: binary.LittleEndian.Uint32(e[0:4]),
			Flags: binary.LittleEndian.Uint32(e[4:8]),
			SLBA:  binary.LittleEndian.Uint64(e[8:16]),
			NLB:   binary.LittleEndian.Uint64(e[16:24]),
		}
		if uint64(ranges[i].Index) != uint64(i) {
			return fmt.Errorf("%w: SNAPSHOT entry %d describes range %d", ErrProtocol, i, ranges[i].Index)
		}
	}
	*m = Snapshot{
		Generation: binary.LittleEndian.Uint64(b[0:8]),
		MBRFlags:   binary.LittleEndian.Uint32(b[12:16]),
		MBRSize:    binary.LittleEndian.Uint64(b[16:24]),
		Ranges:     ranges,
	}
	return nil
}
