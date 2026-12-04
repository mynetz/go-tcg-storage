// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Message framing

package tpersock

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// HeaderSize is the size of the message header in bytes.
const HeaderSize = 16

// sizeAllowance is how many bytes the Size of a message may exceed the
// negotiated maximum transfer by. It leaves room for the fields that
// surround the security protocol data in a payload.
const sizeAllowance = 4096

// statusSize is the size of the status at the start of every reply
// payload.
const statusSize = 4

// ErrProtocol reports a violation of the protocol: a malformed header or
// payload, or a message that a peer must not send at that point.
var ErrProtocol = errors.New("TPer socket protocol error")

// Type is the type of a message.
type Type uint32

// The message types this package implements. The package documentation
// lists the types that version 1.0 of the protocol reserves.
const (
	TypeHello    Type = 0x0001 // HELLO request
	TypeIFSend   Type = 0x0002 // IF_SEND request
	TypeIFRecv   Type = 0x0003 // IF_RECV request
	TypeSnapshot Type = 0x0101 // SNAPSHOT event
)

// String returns the name of the type.
//
// Returns the name the protocol gives the type, or its code in hex for a
// type this package does not implement.
func (t Type) String() string {
	switch t {
	case TypeHello:
		return "HELLO"
	case TypeIFSend:
		return "IF_SEND"
	case TypeIFRecv:
		return "IF_RECV"
	case TypeSnapshot:
		return "SNAPSHOT"
	default:
		return fmt.Sprintf("type 0x%04x", uint32(t))
	}
}

// Flags are the flags in the header of a message. A request sets no flag.
type Flags uint32

const (
	// FlagReply marks a reply, which completes the request with the same
	// ID.
	FlagReply Flags = 1 << 0
	// FlagEvent marks an event, which the request with the same ID
	// caused.
	FlagEvent Flags = 1 << 1
)

// Header is the header of a message.
type Header struct {
	// Type is the message type. A reply has the type of its request.
	Type Type
	// Flags marks replies and events. Bits other than FlagReply and
	// FlagEvent are reserved.
	Flags Flags
	// ID identifies a request. Its replies and events carry the same ID.
	ID uint32
	// Size is the number of payload bytes after the header.
	Size uint32
}

// appendHeader appends the encoded header to b.
//
// Parameters:
//   - b: the buffer to append to.
//   - h: the header.
//
// Returns the extended buffer.
func appendHeader(b []byte, h Header) []byte {
	b = binary.LittleEndian.AppendUint32(b, uint32(h.Type))
	b = binary.LittleEndian.AppendUint32(b, uint32(h.Flags))
	b = binary.LittleEndian.AppendUint32(b, h.ID)
	return binary.LittleEndian.AppendUint32(b, h.Size)
}

// MarshalBinary encodes the header.
//
// Returns the 16 bytes of the header. The error is always nil; it exists
// to implement encoding.BinaryMarshaler.
func (h Header) MarshalBinary() ([]byte, error) {
	return appendHeader(make([]byte, 0, HeaderSize), h), nil
}

// UnmarshalBinary decodes a header.
//
// Parameters:
//   - b: the 16 bytes of the header.
//
// Returns nil, or an error wrapping ErrProtocol if b is not 16 bytes long
// or if the flags mark the message as both a reply and an event.
//
// Reserved flag bits are kept in Flags without being checked, because
// receivers ignore reserved fields.
func (h *Header) UnmarshalBinary(b []byte) error {
	if len(b) != HeaderSize {
		return fmt.Errorf("%w: header of %d bytes, want %d", ErrProtocol, len(b), HeaderSize)
	}
	flags := Flags(binary.LittleEndian.Uint32(b[4:8]))
	if flags&FlagReply != 0 && flags&FlagEvent != 0 {
		return fmt.Errorf("%w: message is both a reply and an event", ErrProtocol)
	}
	*h = Header{
		Type:  Type(binary.LittleEndian.Uint32(b[0:4])),
		Flags: flags,
		ID:    binary.LittleEndian.Uint32(b[8:12]),
		Size:  binary.LittleEndian.Uint32(b[12:16]),
	}
	return nil
}

// ReadMessage reads one message.
//
// Parameters:
//   - r: the stream to read from.
//   - maxTransfer: the maximum transfer that the front end announced in
//     HELLO, or 0 before HELLO.
//
// Returns the header and the payload of the message. The error is io.EOF
// if r ends before the message starts, io.ErrUnexpectedEOF if r ends
// within the message, an error wrapping ErrProtocol if the header is
// invalid or announces more than maxTransfer plus 4096 payload bytes, or
// the error of r. After an error, the stream is no longer in step with
// the peer.
//
// The payload buffer grows with the bytes that arrive instead of being
// allocated from Size up front, so a peer cannot make the reader allocate
// memory it never sends.
func ReadMessage(r io.Reader, maxTransfer uint32) (Header, []byte, error) {
	b := make([]byte, HeaderSize)
	if _, err := io.ReadFull(r, b); err != nil {
		return Header{}, nil, err
	}
	var h Header
	if err := h.UnmarshalBinary(b); err != nil {
		return Header{}, nil, err
	}
	if uint64(h.Size) > uint64(maxTransfer)+sizeAllowance {
		return Header{}, nil, fmt.Errorf("%w: %v message of %d bytes exceeds the maximum transfer of %d bytes",
			ErrProtocol, h.Type, h.Size, maxTransfer)
	}
	payload, err := io.ReadAll(io.LimitReader(r, int64(h.Size)))
	if err != nil {
		return Header{}, nil, err
	}
	if uint64(len(payload)) < uint64(h.Size) {
		return Header{}, nil, io.ErrUnexpectedEOF
	}
	return h, payload, nil
}

// WriteMessage writes one message.
//
// Parameters:
//   - w: the stream to write to.
//   - typ: the message type.
//   - flags: FlagReply for a reply, FlagEvent for an event, or 0 for a
//     request.
//   - id: the ID of the request the message is or belongs to.
//   - payload: the payload; its length becomes the Size of the header.
//
// Returns nil, an error wrapping ErrProtocol if the payload is longer than
// a Size field can count, or the error of w.
//
// Header and payload go to w in a single Write, so that a writer that
// does not split writes delivers each message in one piece.
func WriteMessage(w io.Writer, typ Type, flags Flags, id uint32, payload []byte) error {
	if uint64(len(payload)) > math.MaxUint32 {
		return fmt.Errorf("%w: %v payload of %d bytes", ErrProtocol, typ, len(payload))
	}
	b := make([]byte, 0, HeaderSize+len(payload))
	b = appendHeader(b, Header{Type: typ, Flags: flags, ID: id, Size: uint32(len(payload))})
	_, err := w.Write(append(b, payload...))
	return err
}

// Status is the status at the start of every reply payload.
type Status uint32

const (
	StatusSuccess               Status = 0 // the request was processed
	StatusProtocolError         Status = 1 // the request was malformed
	StatusUnsupported           Status = 2 // the message type, security protocol or reset type is not supported
	StatusInvalid               Status = 3 // a field of the request is invalid
	StatusIncompatible          Status = 4 // HELLO only: the version or features are not compatible
	StatusInternalError         Status = 5 // the back end failed to process the request
	StatusSyncViolation         Status = 6 // IF_SEND only: the command violates the synchronous protocol
	StatusInvalidTransferLength Status = 7 // IF_SEND only: the transfer length is invalid for the command
)

// String returns the name of the status.
//
// Returns the name the protocol gives the status, or its value for an
// unknown status.
func (s Status) String() string {
	switch s {
	case StatusSuccess:
		return "SUCCESS"
	case StatusProtocolError:
		return "PROTOCOL_ERROR"
	case StatusUnsupported:
		return "UNSUPPORTED"
	case StatusInvalid:
		return "INVALID"
	case StatusIncompatible:
		return "INCOMPATIBLE"
	case StatusInternalError:
		return "INTERNAL_ERROR"
	case StatusSyncViolation:
		return "SYNC_VIOLATION"
	case StatusInvalidTransferLength:
		return "INVALID_TRANSFER_LENGTH"
	default:
		return fmt.Sprintf("status %d", uint32(s))
	}
}

// StatusError reports a reply whose status is not SUCCESS.
type StatusError struct {
	// Type is the type of the request.
	Type Type
	// Status is the status of the reply.
	Status Status
}

// Error describes the failed request.
//
// Returns the request type and the status of the reply.
func (e *StatusError) Error() string {
	return fmt.Sprintf("TPer socket: %v request failed with status %v", e.Type, e.Status)
}

// StatusReply is a reply payload that holds the status alone: the reply
// to IF_SEND, and the reply of a back end to a request type it does not
// implement.
type StatusReply struct {
	// Status is the status of the reply.
	Status Status
}

// MarshalBinary encodes the reply payload.
//
// Returns the 4 bytes of the status. The error is always nil; it exists
// to implement encoding.BinaryMarshaler.
func (r StatusReply) MarshalBinary() ([]byte, error) {
	return binary.LittleEndian.AppendUint32(make([]byte, 0, statusSize), uint32(r.Status)), nil
}

// UnmarshalBinary decodes a reply payload that holds the status alone.
//
// Parameters:
//   - b: the payload.
//
// Returns nil, or an error wrapping ErrProtocol if b is not 4 bytes long.
func (r *StatusReply) UnmarshalBinary(b []byte) error {
	if len(b) != statusSize {
		return fmt.Errorf("%w: status reply of %d bytes, want %d", ErrProtocol, len(b), statusSize)
	}
	r.Status = Status(binary.LittleEndian.Uint32(b))
	return nil
}
