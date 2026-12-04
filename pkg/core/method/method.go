// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Implements TCG Storage Core Method calling

package method

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/stream"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

type MethodFlag int

const (
	MethodFlagOptionalAsName MethodFlag = 1
)

var (
	ErrMalformedMethodResponse    = errors.New("method response was malformed")
	ErrEmptyMethodResponse        = errors.New("method response was empty")
	ErrMethodListUnbalanced       = errors.New("method argument list is unbalanced")
	ErrTPerClosedSession          = errors.New("TPer forcefully closed our session")
	ErrReceivedUnexpectedResponse = errors.New("method response was unexpected")
	ErrMethodTimeout              = errors.New("method call timed out waiting for a response")

	MethodStatusSuccess uint = 0x00
	MethodStatusCodeMap      = map[uint]error{
		0x00: errors.New("method returned status SUCCESS"),
		0x01: errors.New("method returned status NOT_AUTHORIZED"),
		0x02: errors.New("method returned status OBSOLETE"),
		0x03: errors.New("method returned status SP_BUSY"),
		0x04: errors.New("method returned status SP_FAILED"),
		0x05: errors.New("method returned status SP_DISABLED"),
		0x06: errors.New("method returned status SP_FROZEN"),
		0x07: errors.New("method returned status NO_SESSIONS_AVAILABLE"),
		0x08: errors.New("method returned status UNIQUENESS_CONFLICT"),
		0x09: errors.New("method returned status INSUFFICIENT_SPACE"),
		0x0A: errors.New("method returned status INSUFFICIENT_ROWS"),
		0x0B: errors.New("method returned status INVALID_COMMAND"), /* from Core Revision 0.9 Draft */
		0x0C: errors.New("method returned status INVALID_PARAMETER"),
		0x0D: errors.New("method returned status INVALID_REFERENCE"),         /* from Core Revision 0.9 Draft */
		0x0E: errors.New("method returned status INVALID_SECMSG_PROPERTIES"), /* from Core Revision 0.9 Draft */
		0x0F: errors.New("method returned status TPER_MALFUNCTION"),
		0x10: errors.New("method returned status TRANSACTION_FAILURE"),
		0x11: errors.New("method returned status RESPONSE_OVERFLOW"),
		0x12: errors.New("method returned status AUTHORITY_LOCKED_OUT"),
		0x3F: errors.New("method returned status FAIL"),
	}

	ErrMethodStatusNotAuthorized       = MethodStatusCodeMap[0x01]
	ErrMethodStatusSPBusy              = MethodStatusCodeMap[0x03]
	ErrMethodStatusNoSessionsAvailable = MethodStatusCodeMap[0x07]
	ErrMethodStatusInvalidParameter    = MethodStatusCodeMap[0x0C]
	ErrMethodStatusAuthorityLockedOut  = MethodStatusCodeMap[0x12]
)

// Status is a method status code: the first value of the status list that
// ends the response to a method.
//
// Ref: Core Spec §5.1.5, Table 166.
type Status uint

const (
	StatusSuccess             Status = 0x00 // Ref: Core Spec §5.1.5.1, Table 166 "SUCCESS"
	StatusNotAuthorized       Status = 0x01 // Ref: Core Spec §5.1.5.2, Table 166 "NOT_AUTHORIZED"
	StatusSPBusy              Status = 0x03 // Ref: Core Spec §5.1.5.3, Table 166 "SP_BUSY"
	StatusSPFailed            Status = 0x04 // Ref: Core Spec §5.1.5.4, Table 166 "SP_FAILED"
	StatusSPDisabled          Status = 0x05 // Ref: Core Spec §5.1.5.5, Table 166 "SP_DISABLED"
	StatusSPFrozen            Status = 0x06 // Ref: Core Spec §5.1.5.6, Table 166 "SP_FROZEN"
	StatusNoSessionsAvailable Status = 0x07 // Ref: Core Spec §5.1.5.7, Table 166 "NO_SESSIONS_AVAILABLE"
	StatusUniquenessConflict  Status = 0x08 // Ref: Core Spec §5.1.5.8, Table 166 "UNIQUENESS_CONFLICT"
	StatusInsufficientSpace   Status = 0x09 // Ref: Core Spec §5.1.5.9, Table 166 "INSUFFICIENT_SPACE"
	StatusInsufficientRows    Status = 0x0A // Ref: Core Spec §5.1.5.10, Table 166 "INSUFFICIENT_ROWS"
	StatusInvalidParameter    Status = 0x0C // Ref: Core Spec §5.1.5.11, Table 166 "INVALID_PARAMETER"
	StatusTPerMalfunction     Status = 0x0F // Ref: Core Spec §5.1.5.12, Table 166 "TPER_MALFUNCTION"
	StatusTransactionFailure  Status = 0x10 // Ref: Core Spec §5.1.5.13, Table 166 "TRANSACTION_FAILURE"
	StatusResponseOverflow    Status = 0x11 // Ref: Core Spec §5.1.5.14, Table 166 "RESPONSE_OVERFLOW"
	StatusAuthorityLockedOut  Status = 0x12 // Ref: Core Spec §5.1.5.15, Table 166 "AUTHORITY_LOCKED_OUT"
	StatusFail                Status = 0x3F // Ref: Core Spec §5.1.5.16, Table 166 "FAIL"
)

// String returns the name of the status code.
//
// Returns the name that Table 166 gives the code, OBSOLETE for the codes
// it retires (0x02, 0x0D and 0x0E), or the code in hex for any other
// value.
//
// Ref: Core Spec §5.1.5, Table 166.
func (s Status) String() string {
	switch s {
	case StatusSuccess:
		return "SUCCESS"
	case StatusNotAuthorized:
		return "NOT_AUTHORIZED"
	case StatusSPBusy:
		return "SP_BUSY"
	case StatusSPFailed:
		return "SP_FAILED"
	case StatusSPDisabled:
		return "SP_DISABLED"
	case StatusSPFrozen:
		return "SP_FROZEN"
	case StatusNoSessionsAvailable:
		return "NO_SESSIONS_AVAILABLE"
	case StatusUniquenessConflict:
		return "UNIQUENESS_CONFLICT"
	case StatusInsufficientSpace:
		return "INSUFFICIENT_SPACE"
	case StatusInsufficientRows:
		return "INSUFFICIENT_ROWS"
	case StatusInvalidParameter:
		return "INVALID_PARAMETER"
	case StatusTPerMalfunction:
		return "TPER_MALFUNCTION"
	case StatusTransactionFailure:
		return "TRANSACTION_FAILURE"
	case StatusResponseOverflow:
		return "RESPONSE_OVERFLOW"
	case StatusAuthorityLockedOut:
		return "AUTHORITY_LOCKED_OUT"
	case StatusFail:
		return "FAIL"
	case 0x02, 0x0D, 0x0E:
		return "OBSOLETE"
	default:
		return fmt.Sprintf("status 0x%02x", uint(s))
	}
}

type Call interface {
	MarshalBinary() ([]byte, error)
	IsEOS() bool
}

type MethodCall struct {
	buf bytes.Buffer
	// Used to verify detect programming errors
	depth int
	flags MethodFlag
}

// Prepare a new method call
func NewMethodCall(iid uid.InvokingID, mid uid.MethodID, flags MethodFlag) *MethodCall {
	m := &MethodCall{bytes.Buffer{}, 0, flags}
	m.buf.Write(stream.Token(stream.Call))
	m.Bytes(iid[:])
	m.Bytes(mid[:])
	// Start argument list
	m.StartList()
	return m
}

// Copy the current state of a method call into a new independent copy
func (m *MethodCall) Clone() *MethodCall {
	mn := &MethodCall{bytes.Buffer{}, m.depth, m.flags}
	mn.buf.Write(m.buf.Bytes())
	return mn
}

func (m *MethodCall) IsEOS() bool {
	return false
}

func (m *MethodCall) StartList() {
	m.depth++
	m.buf.Write(stream.Token(stream.StartList))
}

func (m *MethodCall) EndList() {
	m.depth--
	m.buf.Write(stream.Token(stream.EndList))
}

// Start an optional parameters group
//
// From "3.2.1.2 Method Signature Pseudo-code"
// > Optional parameters are submitted to the method invocation as Named value pairs.
// > The Name portion of the Named value pair SHALL be a uinteger. Starting at zero,
// > these uinteger values are assigned based on the ordering of the optional parameters
// > as defined in this document.
// The above is true for Core 2.0 things like OpalV2 but not for e.g. Enterprise.
// Thus, we provide a way for the code to switch between using uint or string.
func (m *MethodCall) StartOptionalParameter(id uint, name string) {
	m.depth++
	m.buf.Write(stream.Token(stream.StartName))
	if m.flags&MethodFlagOptionalAsName > 0 {
		m.buf.Write(stream.Bytes([]byte(name)))
	} else {
		m.buf.Write(stream.UInt(id))
	}
}

// Add a named value (uint) pair
func (m *MethodCall) NamedUInt(name string, val uint) {
	m.buf.Write(stream.Token(stream.StartName))
	m.buf.Write(stream.Bytes([]byte(name)))
	m.buf.Write(stream.UInt(val))
	m.buf.Write(stream.Token(stream.EndName))
}

// Add a named value (bool) pair
func (m *MethodCall) NamedBool(name string, val bool) {
	if val {
		m.NamedUInt(name, 1)
	} else {
		m.NamedUInt(name, 0)
	}
}

// Token adds a specific token to the MethodCall buffer.
func (m *MethodCall) Token(t stream.TokenType) {
	m.buf.Write(stream.Token(t))
}

// EndOptionalParameter ends the current optional parameter group
func (m *MethodCall) EndOptionalParameter() {
	m.depth--
	m.buf.Write(stream.Token(stream.EndName))
}

// Bytes adds a bytes atom
func (m *MethodCall) Bytes(b []byte) {
	m.buf.Write(stream.Bytes(b))
}

// UInt adds an uint atom
func (m *MethodCall) UInt(v uint) {
	m.buf.Write(stream.UInt(v))
}

// Bool adds a bool atom (as uint)
func (m *MethodCall) Bool(v bool) {
	if v {
		m.UInt(1)
	} else {
		m.UInt(0)
	}
}

func (m *MethodCall) RawByte(b []byte) {
	m.buf.Write(b)
}

// Marshal the complete method call to the data stream representation
func (m *MethodCall) MarshalBinary() ([]byte, error) {
	return m.MarshalBinaryWithStatus(StatusSuccess)
}

// MarshalBinaryWithStatus marshals the complete method call with a status
// list that starts with the given status.
//
// Parameters:
//   - status: the first value of the status list.
//
// Returns the data stream of the call, or ErrMethodListUnbalanced if a
// list or optional parameter of the call is still open.
//
// A host calls a method with SUCCESS, as MarshalBinary does, or with
// another status to abort it (Core Spec §3.2.4.2). A TPer answers a
// Session Manager method with a call of its own, which carries the status
// of the method (Core Spec §5.2.1), and any other method with a
// MethodResponse, whose result list takes the place of the argument list.
//
// Ref: Core Spec §3.2.4.2 "Method Encoding".
func (m *MethodCall) MarshalBinaryWithStatus(status Status) ([]byte, error) {
	mn := *m
	mn.EndList() // End argument list
	// Finish method call
	mn.buf.Write(stream.Token(stream.EndOfData))
	mn.StartList() // Status code list
	mn.buf.Write(stream.UInt(uint(status)))
	mn.buf.Write(stream.UInt(0)) // Reserved
	mn.buf.Write(stream.UInt(0)) // Reserved
	mn.EndList()
	if mn.depth != 0 {
		return nil, ErrMethodListUnbalanced
	}
	return mn.buf.Bytes(), nil
}

// MethodResponse is the response to a method that a host invoked within a
// session: the result list, End of Data and the status list.
//
// A TPer, or a test that plays one, adds the results with the methods of
// MethodCall and completes the response with MarshalBinaryWithStatus.
// The response has the form of a call without the Call token, InvokingID
// and MethodID, so it shares the encoder of calls.
//
// Ref: Core Spec §3.2.4.2 "Method Encoding".
type MethodResponse struct {
	MethodCall
}

// NewMethodResponse prepares the response to a method invoked within a
// session.
//
// Returns the response with its result list open.
//
// Session Manager methods do not take this form: the TPer answers them
// with a call of the same method (Core Spec §5.2.1).
func NewMethodResponse() *MethodResponse {
	r := &MethodResponse{}
	r.StartList()
	return r
}

type EOSMethodCall struct {
}

func (m *EOSMethodCall) MarshalBinary() ([]byte, error) {
	return stream.Token(stream.EndOfSession), nil
}

func (m *EOSMethodCall) IsEOS() bool {
	return true
}
