// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Implements TCG Storage Core Data Stream

package stream

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
)

type TokenType uint8

type List []interface{}

var (
	StartList        TokenType = 0xF0
	EndList          TokenType = 0xF1
	StartName        TokenType = 0xF2
	EndName          TokenType = 0xF3
	Call             TokenType = 0xF8
	EndOfData        TokenType = 0xF9
	EndOfSession     TokenType = 0xFA
	StartTransaction TokenType = 0xFB
	EndTransaction   TokenType = 0xFC
	EmptyAtom        TokenType = 0xFF

	OpalFalse        TokenType = 0x00
	OpalTrue         TokenType = 0x01
	OpalValue        TokenType = 0x01
	OpalPIN          TokenType = 0x03
	OpalWhere        TokenType = 0x00
	ReadLockEnabled  TokenType = 0x05
	WriteLockEnabled TokenType = 0x06

	ErrUnbalancedList = errors.New("message contained unbalanced list structures")
	// Deprecated: Decode decodes medium integer atoms and no longer
	// returns this error.
	ErrMediumIntegerNotImplemented = errors.New("medium integer not implemented")
	// Deprecated: Decode decodes long integer atoms and no longer returns
	// this error.
	ErrLongIntegerNotImplemented = errors.New("long integer not implemented")
)

func (t *TokenType) String() string {
	switch *t {
	case (StartList):
		return "StartList"
	case (EndList):
		return "EndList"
	case (StartName):
		return "StartName"
	case (EndName):
		return "EndName"
	case (Call):
		return "Call"
	case (EndOfData):
		return "EndOfData"
	case (EndOfSession):
		return "EndOfSession"
	case (StartTransaction):
		return "StartTransaction"
	case (EndTransaction):
		return "EndTransaction"
	case (EmptyAtom):
		return "EmptyAtom"
	}
	return "<Unknown>"
}

func Token(tok TokenType) []byte {
	return []byte{byte(tok)}
}

// UInt encodes an unsigned integer as a tiny atom, or as a short atom of
// 2, 4 or 8 bytes.
//
// Parameters:
//   - val: the integer.
//
// Returns the encoded atom.
//
// Values above 32 bits take 8 bytes, as sedutil encodes them; the
// smaller widths stay as they were, so the bytes sent to drives do not
// change.
//
// Ref: Core Spec §3.2.2.3.1.1, Table 05; §3.2.2.3.1.2, Table 07.
func UInt(val uint) []byte {
	if val < 64 {
		return []byte{uint8(val)}
	}
	if val < 65536 {
		x := make([]byte, 3)
		x[0] = 0x82
		binary.BigEndian.PutUint16(x[1:], uint16(val))
		return x
	}
	if uint64(val) <= math.MaxUint32 {
		x := make([]byte, 5)
		x[0] = 0x84
		binary.BigEndian.PutUint32(x[1:], uint32(val))
		return x
	}
	x := make([]byte, 9)
	x[0] = 0x88
	binary.BigEndian.PutUint64(x[1:], uint64(val))
	return x
}

func Bytes(b []byte) []byte {
	// Tiny atom are not used for binary ("3.2.2.3.1 Simple Tokens – Atoms Overview")
	if len(b) < 16 {
		// Short Atom and 0-Length Atom
		return append([]byte{0xa0 | uint8(len(b))}, b...)
	} else if len(b) < 2048 {
		// Medium atom
		return append([]byte{0xd0 | uint8((len(b)>>8)&0x7), uint8(len(b) & 0xff)}, b...)
	} else {
		// Long atom
		return append([]byte{0xe2, uint8((len(b) >> 16) & 0xff), uint8((len(b) >> 8) & 0xff), uint8((len(b) & 0xff))}, b...)
	}
}

// Decode decodes a data stream into its values.
//
// Parameters:
//   - b: the data stream, such as the data of a Data subpacket.
//
// Returns the values in order: a List for each list, a uint for an
// unsigned integer, an int for a signed integer, a []byte for a byte
// sequence, and a TokenType for the other tokens, such as StartName and
// Call. Empty atoms are dropped. Returns a *SyntaxError for a token that
// DecodeTokens cannot decode, for an integer that does not fit in a uint
// or an int, for a continued byte sequence, and, matching
// ErrUnbalancedList, for an End List token without a list to end or a
// list without its End List token.
//
// A host does not announce support for continued tokens in its
// HostProperties, so a TPer does not send any (Core Spec §5.2.2.4.1.8),
// and Decode rejects them rather than joining their parts.
//
// Ref: Core Spec §3.2.2.3; §3.2.2.3.1.5 "Empty Atom"; §3.2.2.3.2.2
// "List".
func Decode(b []byte) (List, error) {
	toks, err := DecodeTokens(b)
	if err != nil {
		return nil, err
	}
	// The list being built is the last one on the stack. A Start List
	// token pushes a new list, and its End List token appends it to the
	// list below.
	type frame struct {
		list List
		off  int
	}
	stack := []frame{{list: List{}}}
	for _, tok := range toks {
		var v interface{}
		switch x := tok.Value.(type) {
		case TokenType:
			switch x {
			case EmptyAtom:
				continue
			case StartList:
				stack = append(stack, frame{list: List{}, off: tok.Offset})
				continue
			case EndList:
				if len(stack) == 1 {
					return nil, &SyntaxError{Offset: tok.Offset, Err: ErrUnbalancedList}
				}
				v = stack[len(stack)-1].list
				stack = stack[:len(stack)-1]
			default:
				v = x
			}
		case uint64:
			if uint64(uint(x)) != x {
				return nil, syntaxError(tok.Offset, "unsigned integer %d does not fit in a uint", x)
			}
			v = uint(x)
		case int64:
			if int64(int(x)) != x {
				return nil, syntaxError(tok.Offset, "signed integer %d does not fit in an int", x)
			}
			v = int(x)
		case []byte:
			if tok.Continued {
				return nil, syntaxError(tok.Offset, "continued byte sequences are not supported")
			}
			v = x
		}
		top := &stack[len(stack)-1]
		top.list = append(top.list, v)
	}
	if len(stack) > 1 {
		return nil, &SyntaxError{Offset: stack[len(stack)-1].off, Err: ErrUnbalancedList}
	}
	return stack[0].list, nil
}

func EqualBytes(obj interface{}, b []byte) bool {
	bd, ok := obj.([]byte)
	if !ok {
		return false
	}
	// Special nil case
	if len(b) == 0 && len(bd) == 0 {
		return true
	}
	return bytes.Equal(b, bd)
}

func EqualToken(obj interface{}, b TokenType) bool {
	byt, ok := obj.([]byte)
	if ok {
		return bytes.Equal(byt, []byte{uint8(b)})
	}
	bd, ok := obj.(TokenType)
	if !ok {
		return false
	}
	return bd == b
}

func EqualUInt(obj interface{}, b uint) bool {
	bd, ok := obj.(uint)
	if !ok {
		return false
	}
	return bd == b
}
