// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package stream

import (
	"bytes"
	"fmt"
	"math"
)

// RawToken is one token of a data stream, decoded but not interpreted.
//
// Decode builds lists from the tokens of a data stream and drops what a
// host does not need. Raw tokens keep everything the encoding tells: the
// position of each token, the Empty atoms, the sequence tokens that
// delimit lists and named values, whether an integer is signed, and the
// parts of a continued byte sequence. A TPer needs this to tell which
// tokens its SSC supports, and where in a method a token appears.
//
// Ref: Core Spec §3.2.2.3 "Tokens", Table 04.
type RawToken struct {
	// Offset is the position of the token's first byte in the data
	// stream.
	Offset int
	// Value is what the token encodes:
	//   - a TokenType for a sequence or control token, or the Empty atom;
	//   - a uint64 for an integer atom whose S bit is clear;
	//   - an int64 for an integer atom whose S bit is set;
	//   - a []byte for a byte atom.
	Value any
	// Continued is set for a byte atom whose S bit is set: a part of a
	// continued byte sequence other than the last.
	Continued bool
}

// SyntaxError reports a data stream that cannot be decoded.
type SyntaxError struct {
	// Offset is the position in the data stream of the token that cannot
	// be decoded.
	Offset int
	// Err describes the problem.
	Err error
}

// Error returns the description of the error and its position.
func (e *SyntaxError) Error() string {
	return fmt.Sprintf("stream: token at offset %d: %v", e.Offset, e.Err)
}

// Unwrap returns the description of the error, so that errors.Is finds
// sentinel errors such as ErrUnbalancedList.
func (e *SyntaxError) Unwrap() error {
	return e.Err
}

// syntaxError returns a *SyntaxError.
//
// Parameters:
//   - off: the position of the token in the data stream.
//   - format, args: describe the problem, as for fmt.Errorf.
//
// Returns the error.
func syntaxError(off int, format string, args ...any) error {
	return &SyntaxError{Offset: off, Err: fmt.Errorf(format, args...)}
}

// DecodeTokens decodes a data stream into its tokens.
//
// Parameters:
//   - b: the data stream, such as the data of a Data subpacket.
//
// Returns the tokens in order. If a token cannot be decoded, it returns
// the tokens before it and a *SyntaxError with the token's offset.
//
// A token cannot be decoded if it is truncated, if its first byte is
// reserved for TCG, if it is a medium or long atom of length 0, if it is a
// short integer atom or continued byte atom of length 0, or if it encodes
// an integer that does not fit in 64 bits, which an implementation may
// limit (Core Spec §3.2.2). Atoms need not have the shortest encoding.
// Byte atoms are copies, so b may be reused.
//
// Ref: Core Spec §3.2.2.3, Tables 04–14.
func DecodeTokens(b []byte) ([]RawToken, error) {
	var toks []RawToken
	for off := 0; off < len(b); {
		tok, n, err := decodeToken(b, off)
		if err != nil {
			return toks, err
		}
		toks = append(toks, tok)
		off += n
	}
	return toks, nil
}

// decodeToken decodes the token at a position of a data stream.
//
// Parameters:
//   - b: the data stream.
//   - off: the position of the token's first byte; off < len(b).
//
// Returns the token and the number of bytes it occupies, or a
// *SyntaxError if it cannot be decoded.
//
// Ref: Core Spec §3.2.2.3, Table 04.
func decodeToken(b []byte, off int) (RawToken, int, error) {
	h := b[off]
	switch {
	case h <= 0x7F:
		return RawToken{Offset: off, Value: decodeTinyAtom(h)}, 1, nil
	case h <= 0xBF:
		// Short atom: 10BS nnnn.
		return decodeAtom(b, off, 1, h&0x20 != 0, h&0x10 != 0, int(h&0x0F))
	case h <= 0xDF:
		// Medium atom: 110B Snnn nnnnnnnn.
		if off+2 > len(b) {
			return RawToken{}, 0, syntaxError(off, "medium atom header is truncated")
		}
		return decodeAtom(b, off, 2, h&0x10 != 0, h&0x08 != 0, int(h&0x07)<<8|int(b[off+1]))
	case h <= 0xE3:
		// Long atom: 1110 00BS and three bytes of length.
		if off+4 > len(b) {
			return RawToken{}, 0, syntaxError(off, "long atom header is truncated")
		}
		n := int(b[off+1])<<16 | int(b[off+2])<<8 | int(b[off+3])
		return decodeAtom(b, off, 4, h&0x02 != 0, h&0x01 != 0, n)
	}
	switch t := TokenType(h); t {
	case StartList, EndList, StartName, EndName, Call, EndOfData, EndOfSession,
		StartTransaction, EndTransaction, EmptyAtom:
		return RawToken{Offset: off, Value: t}, 1, nil
	default:
		return RawToken{}, 0, syntaxError(off, "token 0x%02x is reserved for TCG", h)
	}
}

// decodeTinyAtom decodes a tiny atom, which holds its value in its only
// byte: six bits, unsigned or in two's complement.
//
// Parameters:
//   - h: the byte of the atom, 0x00 to 0x7F.
//
// Returns the value: a uint64 if the sign bit is clear, an int64 if it is
// set.
//
// Ref: Core Spec §3.2.2.3.1.1, Tables 05 and 06.
func decodeTinyAtom(h byte) any {
	d := h & 0x3F
	if h&0x40 == 0 {
		return uint64(d)
	}
	return int64(d) - int64(d&0x20)<<1
}

// decodeAtom decodes a short, medium or long atom from its header fields.
//
// Parameters:
//   - b: the data stream.
//   - off: the position of the atom's first byte.
//   - hdr: the length of the atom's header in bytes.
//   - isBytes: the B bit; the atom holds a byte sequence, not an integer.
//   - s: the S bit; a signed integer, or a non-final part of a continued
//     byte sequence.
//   - n: the length of the atom's data in bytes.
//
// Returns the token and the number of bytes the atom occupies, or a
// *SyntaxError if the atom is truncated, has an invalid length, or holds
// an integer that does not fit in 64 bits.
//
// Medium and long atoms hold at least one byte; a short atom may be empty
// only as a byte sequence that is not continued (Table 09).
//
// Ref: Core Spec §3.2.2.3.1.2 to §3.2.2.3.1.4, Tables 07–13.
func decodeAtom(b []byte, off, hdr int, isBytes, s bool, n int) (RawToken, int, error) {
	switch {
	case n == 0 && hdr > 1:
		return RawToken{}, 0, syntaxError(off, "medium or long atom of length 0")
	case n == 0 && (!isBytes || s):
		return RawToken{}, 0, syntaxError(off, "short integer or continued atom of length 0")
	case off+hdr+n > len(b):
		return RawToken{}, 0, syntaxError(off, "atom of %d bytes is truncated to %d", hdr+n, len(b)-off)
	}
	data := b[off+hdr : off+hdr+n]
	tok := RawToken{Offset: off}
	switch {
	case isBytes:
		tok.Value, tok.Continued = bytes.Clone(data), s
	case s:
		v, ok := decodeInt(data)
		if !ok {
			return RawToken{}, 0, syntaxError(off, "signed integer of %d bytes does not fit in 64 bits", n)
		}
		tok.Value = v
	default:
		v, ok := decodeUint(data)
		if !ok {
			return RawToken{}, 0, syntaxError(off, "unsigned integer of %d bytes does not fit in 64 bits", n)
		}
		tok.Value = v
	}
	return tok, hdr + n, nil
}

// decodeUint decodes an unsigned integer.
//
// Parameters:
//   - data: the integer, big-endian.
//
// Returns the integer and true, or false if it does not fit in 64 bits.
// Leading zero bytes are allowed.
//
// Ref: Core Spec §3.2.2.2 "Endianness".
func decodeUint(data []byte) (uint64, bool) {
	var v uint64
	for _, c := range data {
		if v > math.MaxUint64>>8 {
			return 0, false
		}
		v = v<<8 | uint64(c)
	}
	return v, true
}

// decodeInt decodes a signed integer.
//
// Parameters:
//   - data: the integer in two's complement, big-endian; at least one
//     byte.
//
// Returns the integer and true, or false if it does not fit in 64 bits.
// Leading bytes that only extend the sign are allowed.
//
// Ref: Core Spec §3.2.2.1 a; §3.2.2.2 "Endianness".
func decodeInt(data []byte) (int64, bool) {
	for len(data) > 8 {
		if (data[0] != 0x00 || data[1]&0x80 != 0) && (data[0] != 0xFF || data[1]&0x80 == 0) {
			return 0, false
		}
		data = data[1:]
	}
	var u uint64
	for _, c := range data {
		u = u<<8 | uint64(c)
	}
	shift := 64 - 8*len(data)
	return int64(u<<shift) >> shift, true
}
