// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package comid implements the payloads of ComID management, which hosts
// and TPers exchange on security protocol 0x02.
//
// A host asks for a dynamically allocated ComID with GET_COMID, an IF-RECV
// on ComID 0x0000 that returns an ExtendedComID. It manages a ComID it
// holds with pairs of commands on that ComID: HANDLE_COMID_REQUEST, an
// IF-SEND that carries a Request, and GET_COMID_RESPONSE, an IF-RECV that
// returns the Response to the latest request. VERIFY_COMID_VALID asks for
// the state of an Extended ComID; STACK_RESET resets the synchronous
// protocol stack of a ComID.
//
// All fields are big-endian, as everywhere in TCG Storage. The package
// only encodes and decodes payloads: which ComIDs a TPer serves, and what
// a stack reset does, is up to the TPer.
//
// Ref: Core Spec §3.3.3 "ComID Management"; §3.3.4.3.1 "GET_COMID";
// §3.3.4.7 "Communication Layer Commands".
package comid

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// Sizes of the payloads and their parts in bytes.
const (
	extendedComIDSize    = 4
	requestSize          = 8
	responseHeaderSize   = 12
	verifyComIDValidSize = 34
	timeSize             = 10
	stackResetStatusSize = 4
)

// ErrInvalidPayload reports a ComID management payload that cannot be
// encoded or decoded.
var ErrInvalidPayload = errors.New("invalid ComID management payload")

// ExtendedComID is a ComID together with its ComID Extension, which a TPer
// generates every time it issues the ComID dynamically.
//
// It is 4 bytes long: the ComID, MSB first, then the extension. It is also
// the payload of GET_COMID, which carries all zeros when the TPer cannot
// assign a ComID. Statically allocated and reserved ComIDs have the
// extension 0x0000, and a TPer never issues the extension 0xFFFF, which
// marks an inactive ComID.
//
// Ref: Core Spec §3.3.3.1 "Extended ComID"; §3.3.4.3.1, Table 28.
type ExtendedComID struct {
	ComID     uint16
	Extension uint16
}

// MarshalBinary encodes the Extended ComID.
//
// Returns the 4 bytes of the Extended ComID. The error is always nil; it
// exists to implement encoding.BinaryMarshaler.
func (e ExtendedComID) MarshalBinary() ([]byte, error) {
	return appendExtendedComID(make([]byte, 0, extendedComIDSize), e), nil
}

// UnmarshalBinary decodes an Extended ComID.
//
// Parameters:
//   - b: the 4 bytes of the Extended ComID.
//
// Returns nil, or an error wrapping ErrInvalidPayload if b is not 4 bytes
// long.
func (e *ExtendedComID) UnmarshalBinary(b []byte) error {
	if len(b) != extendedComIDSize {
		return fmt.Errorf("%w: Extended ComID of %d bytes, want %d", ErrInvalidPayload, len(b), extendedComIDSize)
	}
	*e = ExtendedComID{
		ComID:     binary.BigEndian.Uint16(b[0:2]),
		Extension: binary.BigEndian.Uint16(b[2:4]),
	}
	return nil
}

// appendExtendedComID appends the encoded Extended ComID to b.
//
// Parameters:
//   - b: the buffer to append to.
//   - e: the Extended ComID.
//
// Returns the extended buffer.
func appendExtendedComID(b []byte, e ExtendedComID) []byte {
	b = binary.BigEndian.AppendUint16(b, e.ComID)
	return binary.BigEndian.AppendUint16(b, e.Extension)
}

// RequestCode identifies a HANDLE_COMID_REQUEST, and the request that a
// GET_COMID_RESPONSE answers.
type RequestCode uint32

const (
	RequestNone             RequestCode = 0x00000000 // Ref: Core Spec §3.3.4.7.3, Table 31 "No Response Available"
	RequestVerifyComIDValid RequestCode = 0x00000001 // Ref: Core Spec §3.3.4.7.4, Table 32 "VERIFY_COMID_VALID"
	RequestStackReset       RequestCode = 0x00000002 // Ref: Core Spec §3.3.4.7.5, Table 35 "STACK_RESET"
)

// String returns the name of the request code.
//
// Returns the name the Core Spec gives the request, or the code in hex for
// an unknown code.
func (c RequestCode) String() string {
	switch c {
	case RequestNone:
		return "no request"
	case RequestVerifyComIDValid:
		return "VERIFY_COMID_VALID"
	case RequestStackReset:
		return "STACK_RESET"
	default:
		return fmt.Sprintf("request 0x%08x", uint32(c))
	}
}

// Request is the payload of HANDLE_COMID_REQUEST.
//
// The payload is the Extended ComID that the request concerns and the
// request code, followed by reserved bytes up to the transfer length,
// which are sent as zeros and ignored:
//
//	Bytes  Field
//	0–3    Extended ComID
//	4–7    Request Code
//	8–     Reserved
//
// Ref: Core Spec §3.3.4.7.1; §3.3.4.7.4, Table 32; §3.3.4.7.5, Table 35.
type Request struct {
	ExtendedComID ExtendedComID
	Code          RequestCode
}

// MarshalBinary encodes the request.
//
// Returns the 8 bytes of the Extended ComID and the request code, without
// the reserved bytes that a host may add. The error is always nil; it
// exists to implement encoding.BinaryMarshaler.
func (r Request) MarshalBinary() ([]byte, error) {
	b := appendExtendedComID(make([]byte, 0, requestSize), r.ExtendedComID)
	return binary.BigEndian.AppendUint32(b, uint32(r.Code)), nil
}

// UnmarshalBinary decodes a request.
//
// Parameters:
//   - b: the payload of the IF-SEND; reserved bytes after the request
//     code are ignored.
//
// Returns nil, or an error wrapping ErrInvalidPayload if b is shorter than
// 8 bytes. A TPer reports such an IF-SEND to the host as "Invalid
// Transfer Length parameter on IF-SEND" (Core Spec §3.3.4.7.5).
func (r *Request) UnmarshalBinary(b []byte) error {
	if len(b) < requestSize {
		return fmt.Errorf("%w: request of %d bytes is shorter than %d", ErrInvalidPayload, len(b), requestSize)
	}
	*r = Request{
		ExtendedComID: ExtendedComID{
			ComID:     binary.BigEndian.Uint16(b[0:2]),
			Extension: binary.BigEndian.Uint16(b[2:4]),
		},
		Code: RequestCode(binary.BigEndian.Uint32(b[4:8])),
	}
	return nil
}

// Response is the payload of GET_COMID_RESPONSE: the answer to the latest
// HANDLE_COMID_REQUEST on a ComID.
//
// The payload is a header and the data of the answer, padded with zeros
// to the allocation length:
//
//	Bytes   Field
//	0–3     Extended ComID
//	4–7     Request Code
//	8–9     Reserved
//	10–11   Available Data Length
//	12–     Data
//
// Two responses carry no data: "No Response Available" has the request
// code RequestNone (Table 31), and "Pending" answers a STACK_RESET that is
// still in progress (Table 37).
//
// Ref: Core Spec §3.3.4.7.2; §3.3.4.7.3, Table 31; Tables 33, 36 and 37.
type Response struct {
	ExtendedComID ExtendedComID
	Code          RequestCode
	// Data is the data of the answer; its length is the Available Data
	// Length.
	Data []byte
}

// MarshalBinary encodes the response.
//
// Returns the 12 bytes of the header followed by Data, without padding,
// or an error wrapping ErrInvalidPayload if Data is longer than the
// Available Data Length field can count.
func (r Response) MarshalBinary() ([]byte, error) {
	if len(r.Data) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: %d data bytes", ErrInvalidPayload, len(r.Data))
	}
	b := appendExtendedComID(make([]byte, 0, responseHeaderSize+len(r.Data)), r.ExtendedComID)
	b = binary.BigEndian.AppendUint32(b, uint32(r.Code))
	b = append(b, 0x00, 0x00)
	b = binary.BigEndian.AppendUint16(b, uint16(len(r.Data)))
	return append(b, r.Data...), nil
}

// UnmarshalBinary decodes a response.
//
// Parameters:
//   - b: the payload of the IF-RECV, usually a host buffer that is longer
//     than the response and padded with zeros.
//
// Returns nil, or an error wrapping ErrInvalidPayload if b is shorter than
// the header, or than the data its Available Data Length announces. A
// host that sees the latter may repeat GET_COMID_RESPONSE with a larger
// allocation (Core Spec §3.3.4.7.2). Data is a copy, so b may be reused.
func (r *Response) UnmarshalBinary(b []byte) error {
	if len(b) < responseHeaderSize {
		return fmt.Errorf("%w: response of %d bytes is shorter than the header", ErrInvalidPayload, len(b))
	}
	n := int(binary.BigEndian.Uint16(b[10:12]))
	if responseHeaderSize+n > len(b) {
		return fmt.Errorf("%w: response announces %d data bytes, but only %d arrived",
			ErrInvalidPayload, n, len(b)-responseHeaderSize)
	}
	*r = Response{
		ExtendedComID: ExtendedComID{
			ComID:     binary.BigEndian.Uint16(b[0:2]),
			Extension: binary.BigEndian.Uint16(b[2:4]),
		},
		Code: RequestCode(binary.BigEndian.Uint32(b[4:8])),
		Data: bytes.Clone(b[responseHeaderSize : responseHeaderSize+n]),
	}
	return nil
}

// State is the state of an Extended ComID, as VERIFY_COMID_VALID reports
// it.
//
// Issued and Associated ComIDs are active. An Extended ComID is Invalid if
// the TPer has not issued it since the last reset, or if its ComID has
// been issued again with another extension.
//
// Ref: Core Spec §3.3.3.1, Table 33.
type State uint32

const (
	StateInvalid    State = 0x00000000 // Ref: Core Spec §3.3.4.7.4, Table 33 "Invalid"
	StateInactive   State = 0x00000001 // Ref: Core Spec §3.3.4.7.4, Table 33 "Inactive"
	StateIssued     State = 0x00000002 // Ref: Core Spec §3.3.4.7.4, Table 33 "Issued"
	StateAssociated State = 0x00000003 // Ref: Core Spec §3.3.4.7.4, Table 33 "Associated"
)

// String returns the name of the state.
//
// Returns the name the Core Spec gives the state, or its value for an
// unknown state.
func (s State) String() string {
	switch s {
	case StateInvalid:
		return "Invalid"
	case StateInactive:
		return "Inactive"
	case StateIssued:
		return "Issued"
	case StateAssociated:
		return "Associated"
	default:
		return fmt.Sprintf("state %d", uint32(s))
	}
}

// Time is a point in time in the 10-byte date format of the Core Spec.
//
//	Bytes  Field
//	0–1    Year, 1970 to 9999
//	2      Month, 1 to 12
//	3      Day, 1 to 31
//	4      Hour, 0 to 23
//	5      Minute, 0 to 59
//	6      Second, 0 to 59
//	7–8    Fraction, 0 to 999
//	9      Reserved
//
// The zero Time, all bytes zero, is what a TPer without a real-time clock
// reports.
//
// Ref: Core Spec §3.3.4.7.4, Table 34.
type Time struct {
	Year     uint16
	Month    uint8
	Day      uint8
	Hour     uint8
	Minute   uint8
	Second   uint8
	Fraction uint16
}

// appendTime appends the encoded time to b.
//
// Parameters:
//   - b: the buffer to append to.
//   - t: the time.
//
// Returns the extended buffer.
func appendTime(b []byte, t Time) []byte {
	b = binary.BigEndian.AppendUint16(b, t.Year)
	b = append(b, t.Month, t.Day, t.Hour, t.Minute, t.Second)
	b = binary.BigEndian.AppendUint16(b, t.Fraction)
	return append(b, 0x00)
}

// readTime decodes a time.
//
// Parameters:
//   - b: the 10 bytes of the time.
//
// Returns the time; the reserved byte is ignored.
func readTime(b []byte) Time {
	return Time{
		Year:     binary.BigEndian.Uint16(b[0:2]),
		Month:    b[2],
		Day:      b[3],
		Hour:     b[4],
		Minute:   b[5],
		Second:   b[6],
		Fraction: binary.BigEndian.Uint16(b[7:9]),
	}
}

// VerifyComIDValid is the data of the response to VERIFY_COMID_VALID.
//
// It follows the response header, so the offsets of the Core Spec start
// at byte 12:
//
//	Bytes   Field
//	12–15   State of the Extended ComID
//	16–25   Allocated: time of allocation since the last reset
//	26–35   Expiry: time of expiry since the last reset
//	36–45   SinceReset: time since the last reset of the TPer
//
// For an Invalid or Inactive Extended ComID only SinceReset is valid.
//
// Ref: Core Spec §3.3.4.7.4, Table 33.
type VerifyComIDValid struct {
	State      State
	Allocated  Time
	Expiry     Time
	SinceReset Time
}

// MarshalBinary encodes the data of a VERIFY_COMID_VALID response.
//
// Returns the 34 bytes of the data. The error is always nil; it exists to
// implement encoding.BinaryMarshaler.
func (v VerifyComIDValid) MarshalBinary() ([]byte, error) {
	b := binary.BigEndian.AppendUint32(make([]byte, 0, verifyComIDValidSize), uint32(v.State))
	b = appendTime(b, v.Allocated)
	b = appendTime(b, v.Expiry)
	return appendTime(b, v.SinceReset), nil
}

// UnmarshalBinary decodes the data of a VERIFY_COMID_VALID response.
//
// Parameters:
//   - b: the Data of the Response, 34 bytes long.
//
// Returns nil, or an error wrapping ErrInvalidPayload if b is not 34 bytes
// long, the Available Data Length that the Core Spec defines.
func (v *VerifyComIDValid) UnmarshalBinary(b []byte) error {
	if len(b) != verifyComIDValidSize {
		return fmt.Errorf("%w: VERIFY_COMID_VALID data of %d bytes, want %d",
			ErrInvalidPayload, len(b), verifyComIDValidSize)
	}
	*v = VerifyComIDValid{
		State:      State(binary.BigEndian.Uint32(b[0:4])),
		Allocated:  readTime(b[4:14]),
		Expiry:     readTime(b[14:24]),
		SinceReset: readTime(b[24:34]),
	}
	return nil
}

// StackResetStatus is the data of the response to STACK_RESET, which
// tells whether the TPer reset the synchronous protocol stack of the
// ComID.
//
// Ref: Core Spec §3.3.4.7.5, Table 36.
type StackResetStatus uint32

const (
	StackResetSuccess StackResetStatus = 0x00000000 // Ref: Core Spec §3.3.4.7.5, Table 36 "Success"
	StackResetFailure StackResetStatus = 0x00000001 // Ref: Core Spec §3.3.4.7.5, Table 36 "Failure"
)

// MarshalBinary encodes the data of a STACK_RESET response.
//
// Returns the 4 bytes of the status. The error is always nil; it exists to
// implement encoding.BinaryMarshaler.
func (s StackResetStatus) MarshalBinary() ([]byte, error) {
	return binary.BigEndian.AppendUint32(make([]byte, 0, stackResetStatusSize), uint32(s)), nil
}

// UnmarshalBinary decodes the data of a STACK_RESET response.
//
// Parameters:
//   - b: the Data of the Response, 4 bytes long.
//
// Returns nil, or an error wrapping ErrInvalidPayload if b is not 4 bytes
// long. A STACK_RESET response without data is "Pending", which the
// caller recognizes before decoding.
func (s *StackResetStatus) UnmarshalBinary(b []byte) error {
	if len(b) != stackResetStatusSize {
		return fmt.Errorf("%w: STACK_RESET data of %d bytes, want %d", ErrInvalidPayload, len(b), stackResetStatusSize)
	}
	*s = StackResetStatus(binary.BigEndian.Uint32(b))
	return nil
}
