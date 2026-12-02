// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// IF_SEND and IF_RECV requests and replies

package tpersock

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
)

// commandSize is the size of an IF_RECV request, and of the fixed part of
// an IF_SEND request, in bytes.
const commandSize = 16

// ifRecvReplySize is the size of the fixed part of an IF_RECV reply in
// bytes.
const ifRecvReplySize = 8

// IFSend is the payload of an IF_SEND request, which forwards a Security
// Send command with security protocol 0x01 or 0x02.
//
// The back end executes the security protocol data and answers with a
// StatusReply. It reports the state changes the command causes as events
// before the reply. The fields carry those of the NVMe command unchanged:
//
//	Offset  Size    Field
//	0       1       Protocol
//	1       1       NSSF
//	2       2       SPSP
//	4       4       NSID
//	8       4       length of Data
//	12      4       reserved
//	16      length  Data
//
// Ref: SIIS v1.20 §6.3.1, Table 23.
type IFSend struct {
	// Protocol is the Security Protocol field of the command.
	Protocol uint8
	// NSSF is the NVMe Security Specific Field of the command.
	NSSF uint8
	// SPSP is the SP Specific field of the command: SPSP1 in bits 15:8
	// and SPSP0 in bits 7:0. For the TCG Storage protocols it is the
	// ComID.
	SPSP uint16
	// NSID is the Namespace Identifier field of the command.
	NSID uint32
	// Data is the security protocol data from the host. Its length is the
	// Transfer Length of the command.
	Data []byte
}

// MarshalBinary encodes the IF_SEND request payload.
//
// Returns the 16 bytes of the fixed part followed by Data, or an error
// wrapping ErrProtocol if Data is longer than the length field can count.
func (m IFSend) MarshalBinary() ([]byte, error) {
	if uint64(len(m.Data)) > math.MaxUint32 {
		return nil, fmt.Errorf("%w: IF_SEND data of %d bytes", ErrProtocol, len(m.Data))
	}
	b := make([]byte, commandSize, commandSize+len(m.Data))
	b[0] = m.Protocol
	b[1] = m.NSSF
	binary.LittleEndian.PutUint16(b[2:4], m.SPSP)
	binary.LittleEndian.PutUint32(b[4:8], m.NSID)
	binary.LittleEndian.PutUint32(b[8:12], uint32(len(m.Data)))
	return append(b, m.Data...), nil
}

// UnmarshalBinary decodes an IF_SEND request payload.
//
// Parameters:
//   - b: the payload.
//
// Returns nil, or an error wrapping ErrProtocol if b is shorter than the
// fixed part or its length field disagrees with the bytes that follow.
// Data is a copy, so b may be reused.
//
// The reserved bytes are ignored.
func (m *IFSend) UnmarshalBinary(b []byte) error {
	if len(b) < commandSize {
		return fmt.Errorf("%w: IF_SEND request of %d bytes is shorter than %d", ErrProtocol, len(b), commandSize)
	}
	if n := binary.LittleEndian.Uint32(b[8:12]); uint64(n) != uint64(len(b)-commandSize) {
		return fmt.Errorf("%w: IF_SEND request announces %d data bytes but carries %d",
			ErrProtocol, n, len(b)-commandSize)
	}
	*m = IFSend{
		Protocol: b[0],
		NSSF:     b[1],
		SPSP:     binary.LittleEndian.Uint16(b[2:4]),
		NSID:     binary.LittleEndian.Uint32(b[4:8]),
		Data:     bytes.Clone(b[commandSize:]),
	}
	return nil
}

// IFRecv is the payload of an IF_RECV request, which forwards a Security
// Receive command with security protocol 0x01 or 0x02.
//
// The back end answers with an IFRecvReply. The fields carry those of the
// NVMe command unchanged:
//
//	Offset  Size  Field
//	0       1     Protocol
//	1       1     NSSF
//	2       2     SPSP
//	4       4     NSID
//	8       4     AllocLength
//	12      4     reserved
//
// Ref: SIIS v1.20 §6.3.2, Table 24.
type IFRecv struct {
	// Protocol is the Security Protocol field of the command.
	Protocol uint8
	// NSSF is the NVMe Security Specific Field of the command.
	NSSF uint8
	// SPSP is the SP Specific field of the command: SPSP1 in bits 15:8
	// and SPSP0 in bits 7:0. For the TCG Storage protocols it is the
	// ComID.
	SPSP uint16
	// NSID is the Namespace Identifier field of the command.
	NSID uint32
	// AllocLength is the Allocation Length of the command in bytes.
	AllocLength uint32
}

// MarshalBinary encodes the IF_RECV request payload.
//
// Returns the 16 bytes of the payload. The error is always nil; it exists
// to implement encoding.BinaryMarshaler.
func (m IFRecv) MarshalBinary() ([]byte, error) {
	b := make([]byte, commandSize)
	b[0] = m.Protocol
	b[1] = m.NSSF
	binary.LittleEndian.PutUint16(b[2:4], m.SPSP)
	binary.LittleEndian.PutUint32(b[4:8], m.NSID)
	binary.LittleEndian.PutUint32(b[8:12], m.AllocLength)
	return b, nil
}

// UnmarshalBinary decodes an IF_RECV request payload.
//
// Parameters:
//   - b: the payload.
//
// Returns nil, or an error wrapping ErrProtocol if b is not 16 bytes long.
//
// The reserved bytes are ignored.
func (m *IFRecv) UnmarshalBinary(b []byte) error {
	if len(b) != commandSize {
		return fmt.Errorf("%w: IF_RECV request of %d bytes, want %d", ErrProtocol, len(b), commandSize)
	}
	*m = IFRecv{
		Protocol:    b[0],
		NSSF:        b[1],
		SPSP:        binary.LittleEndian.Uint16(b[2:4]),
		NSID:        binary.LittleEndian.Uint32(b[4:8]),
		AllocLength: binary.LittleEndian.Uint32(b[8:12]),
	}
	return nil
}

// IFRecvReply is the payload of an IF_RECV reply.
//
// A reply whose status is not SUCCESS carries no data:
//
//	Offset  Size    Field
//	0       4       Status
//	4       4       length of Data
//	8       length  Data
type IFRecvReply struct {
	// Status is the status of the reply.
	Status Status
	// Data is the security protocol data for the host. It must not be
	// longer than the AllocLength of the request.
	Data []byte
}

// MarshalBinary encodes the IF_RECV reply payload.
//
// Returns the 8 bytes of the fixed part followed by Data, or an error
// wrapping ErrProtocol if Data is longer than the length field can count.
func (m IFRecvReply) MarshalBinary() ([]byte, error) {
	if uint64(len(m.Data)) > math.MaxUint32 {
		return nil, fmt.Errorf("%w: IF_RECV data of %d bytes", ErrProtocol, len(m.Data))
	}
	b := make([]byte, ifRecvReplySize, ifRecvReplySize+len(m.Data))
	binary.LittleEndian.PutUint32(b[0:4], uint32(m.Status))
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(m.Data)))
	return append(b, m.Data...), nil
}

// UnmarshalBinary decodes an IF_RECV reply payload.
//
// Parameters:
//   - b: the payload.
//
// Returns nil, or an error wrapping ErrProtocol if b is shorter than the
// fixed part or its length field disagrees with the bytes that follow.
// Data is a copy, so b may be reused.
//
// The decoder does not compare the data with the allocation length; that
// is up to the front end, which knows the request.
func (m *IFRecvReply) UnmarshalBinary(b []byte) error {
	if len(b) < ifRecvReplySize {
		return fmt.Errorf("%w: IF_RECV reply of %d bytes is shorter than %d", ErrProtocol, len(b), ifRecvReplySize)
	}
	if n := binary.LittleEndian.Uint32(b[4:8]); uint64(n) != uint64(len(b)-ifRecvReplySize) {
		return fmt.Errorf("%w: IF_RECV reply announces %d data bytes but carries %d",
			ErrProtocol, n, len(b)-ifRecvReplySize)
	}
	*m = IFRecvReply{
		Status: Status(binary.LittleEndian.Uint32(b[0:4])),
		Data:   bytes.Clone(b[ifRecvReplySize:]),
	}
	return nil
}
