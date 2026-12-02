// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// HELLO request and reply

package tpersock

import (
	"encoding/binary"
	"fmt"
)

// The protocol version this package implements.
const (
	VersionMajor uint16 = 1
	VersionMinor uint16 = 0
)

// Sizes of the HELLO payloads in bytes.
const (
	helloSize      = 40
	helloReplySize = 32
)

// Hello is the payload of a HELLO request, the first request of a
// connection.
//
// The front end announces the enforcement features and erase mechanisms
// it implements, and the back end replies with those it uses. Both are
// bit sets:
//
//	Feature bit  Name          The front end
//	0            RANGES        enforces the read and write lock state of every range on I/O commands
//	1            MBR_SHADOW    serves reads from an active shadow region with MBR_READ and rejects writes to it
//	2            ERASE         executes ERASE events
//	3            RESET_EVENTS  sends RESET requests when the device is reset
//
//	Mechanism bit  Name        The front end
//	0              ZERO        writes zeroes to the span
//	1              DEALLOCATE  deallocates the span; offered only if deallocated logical blocks read as zeroes
//
// Other bits are reserved. A back end must not advertise a capability to
// the host, for example in Level 0 Discovery, whose enforcement depends on
// a feature that was not negotiated.
//
// The payload is 40 bytes long:
//
//	Offset  Size  Field
//	0       2     VersionMajor
//	2       2     VersionMinor
//	4       4     reserved
//	8       8     Features
//	16      4     LBASize
//	20      4     MaxRanges
//	24      8     Capacity
//	32      4     MaxTransfer
//	36      4     EraseMechanisms
type Hello struct {
	// VersionMajor is the protocol major version of the front end.
	VersionMajor uint16
	// VersionMinor is the protocol minor version of the front end.
	VersionMinor uint16
	// Features is the set of enforcement features the front end
	// implements.
	Features uint64
	// LBASize is the logical block size of the namespace in bytes.
	LBASize uint32
	// MaxRanges is the largest number of ranges, the Global range
	// included, that the front end can enforce.
	MaxRanges uint32
	// Capacity is the size of the namespace in logical blocks.
	Capacity uint64
	// MaxTransfer is the largest security protocol payload in bytes that
	// the front end forwards in one IF_SEND or accepts in one IF_RECV. It
	// sets the size limit of the messages on the connection.
	MaxTransfer uint32
	// EraseMechanisms is the set of erase mechanisms the front end
	// implements.
	EraseMechanisms uint32
}

// MarshalBinary encodes the HELLO request payload.
//
// Returns the 40 bytes of the payload. The error is always nil; it exists
// to implement encoding.BinaryMarshaler.
func (m Hello) MarshalBinary() ([]byte, error) {
	b := make([]byte, helloSize)
	binary.LittleEndian.PutUint16(b[0:2], m.VersionMajor)
	binary.LittleEndian.PutUint16(b[2:4], m.VersionMinor)
	binary.LittleEndian.PutUint64(b[8:16], m.Features)
	binary.LittleEndian.PutUint32(b[16:20], m.LBASize)
	binary.LittleEndian.PutUint32(b[20:24], m.MaxRanges)
	binary.LittleEndian.PutUint64(b[24:32], m.Capacity)
	binary.LittleEndian.PutUint32(b[32:36], m.MaxTransfer)
	binary.LittleEndian.PutUint32(b[36:40], m.EraseMechanisms)
	return b, nil
}

// UnmarshalBinary decodes a HELLO request payload.
//
// Parameters:
//   - b: the payload.
//
// Returns nil, or an error wrapping ErrProtocol if b is not 40 bytes long.
//
// The reserved bytes are ignored. The decoder checks no field against the
// back end's capabilities; answering an incompatible request with the
// status INCOMPATIBLE is up to the back end.
func (m *Hello) UnmarshalBinary(b []byte) error {
	if len(b) != helloSize {
		return fmt.Errorf("%w: HELLO request of %d bytes, want %d", ErrProtocol, len(b), helloSize)
	}
	*m = Hello{
		VersionMajor:    binary.LittleEndian.Uint16(b[0:2]),
		VersionMinor:    binary.LittleEndian.Uint16(b[2:4]),
		Features:        binary.LittleEndian.Uint64(b[8:16]),
		LBASize:         binary.LittleEndian.Uint32(b[16:20]),
		MaxRanges:       binary.LittleEndian.Uint32(b[20:24]),
		Capacity:        binary.LittleEndian.Uint64(b[24:32]),
		MaxTransfer:     binary.LittleEndian.Uint32(b[32:36]),
		EraseMechanisms: binary.LittleEndian.Uint32(b[36:40]),
	}
	return nil
}

// HelloReply is the payload of a HELLO reply.
//
// A front end treats a successful reply that violates the constraint of
// a field as a protocol error. The payload is 32 bytes long, whatever the
// status:
//
//	Offset  Size  Field
//	0       4     Status
//	4       2     VersionMajor
//	6       2     VersionMinor
//	8       8     Features
//	16      2     SSC
//	18      2     reserved
//	20      4     NumRanges
//	24      4     EraseMechanisms
//	28      4     reserved
type HelloReply struct {
	// Status is the status of the reply. With any status other than
	// SUCCESS, the back end has sent no SNAPSHOT, and the front end closes
	// the connection.
	Status Status
	// VersionMajor is the protocol major version of the back end. It must
	// equal the front end's.
	VersionMajor uint16
	// VersionMinor is the protocol minor version of the back end.
	VersionMinor uint16
	// Features is the set of features the back end uses. It must be a
	// subset of the front end's.
	Features uint64
	// SSC is the Level 0 Discovery feature code of the Security Subsystem
	// Class that the back end implements, such as 0x0303 for Pyrite SSC
	// 2.01 (Pyrite SSC v2.01 §3.1.1.4, Table 6). It is informational.
	SSC uint16
	// NumRanges is the number of ranges, the Global range included. It
	// must not exceed the front end's MaxRanges.
	NumRanges uint32
	// EraseMechanisms is the set of erase mechanisms the back end may
	// request. It must be a subset of the front end's.
	EraseMechanisms uint32
}

// MarshalBinary encodes the HELLO reply payload.
//
// Returns the 32 bytes of the payload. The error is always nil; it exists
// to implement encoding.BinaryMarshaler.
func (m HelloReply) MarshalBinary() ([]byte, error) {
	b := make([]byte, helloReplySize)
	binary.LittleEndian.PutUint32(b[0:4], uint32(m.Status))
	binary.LittleEndian.PutUint16(b[4:6], m.VersionMajor)
	binary.LittleEndian.PutUint16(b[6:8], m.VersionMinor)
	binary.LittleEndian.PutUint64(b[8:16], m.Features)
	binary.LittleEndian.PutUint16(b[16:18], m.SSC)
	binary.LittleEndian.PutUint32(b[20:24], m.NumRanges)
	binary.LittleEndian.PutUint32(b[24:28], m.EraseMechanisms)
	return b, nil
}

// UnmarshalBinary decodes a HELLO reply payload.
//
// Parameters:
//   - b: the payload.
//
// Returns nil, or an error wrapping ErrProtocol if b is not 32 bytes long.
//
// The reserved bytes are ignored. The decoder checks no field against the
// HELLO request; that is up to the front end, which knows what it sent.
func (m *HelloReply) UnmarshalBinary(b []byte) error {
	if len(b) != helloReplySize {
		return fmt.Errorf("%w: HELLO reply of %d bytes, want %d", ErrProtocol, len(b), helloReplySize)
	}
	*m = HelloReply{
		Status:          Status(binary.LittleEndian.Uint32(b[0:4])),
		VersionMajor:    binary.LittleEndian.Uint16(b[4:6]),
		VersionMinor:    binary.LittleEndian.Uint16(b[6:8]),
		Features:        binary.LittleEndian.Uint64(b[8:16]),
		SSC:             binary.LittleEndian.Uint16(b[16:18]),
		NumRanges:       binary.LittleEndian.Uint32(b[20:24]),
		EraseMechanisms: binary.LittleEndian.Uint32(b[24:28]),
	}
	return nil
}
