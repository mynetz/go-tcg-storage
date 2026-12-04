// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package stream

import (
	"encoding/hex"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

// unhex decodes a hex string with spaces, as the test vectors are written.
func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad test vector %q: %v", s, err)
	}
	return b
}

// TestDecodeTokens decodes one token of every kind, written by hand from
// the atom tables of the Core Spec.
//
// Ref: Core Spec §3.2.2.3, Tables 04–14.
func TestDecodeTokens(t *testing.T) {
	tests := []struct {
		name string
		data string
		want RawToken
	}{
		// Tiny atoms: 0 S dddddd (Tables 05 and 06).
		{"tiny unsigned 0", "00", RawToken{Value: uint64(0)}},
		{"tiny unsigned 63", "3F", RawToken{Value: uint64(63)}},
		{"tiny signed 0", "40", RawToken{Value: int64(0)}},
		{"tiny signed 31", "5F", RawToken{Value: int64(31)}},
		{"tiny signed -32", "60", RawToken{Value: int64(-32)}},
		{"tiny signed -1", "7F", RawToken{Value: int64(-1)}},
		// Short atoms: 10 B S nnnn (Tables 07 to 09).
		{"short unsigned", "81 FF", RawToken{Value: uint64(255)}},
		{"short unsigned 8 bytes", "88 FF FF FF FF FF FF FF FF", RawToken{Value: uint64(math.MaxUint64)}},
		{"short unsigned leading zeros", "89 00 00 00 00 00 00 00 00 01", RawToken{Value: uint64(1)}},
		{"short signed", "91 FF", RawToken{Value: int64(-1)}},
		{"short signed positive", "92 7F FF", RawToken{Value: int64(32767)}},
		{"short signed minimum", "98 80 00 00 00 00 00 00 00", RawToken{Value: int64(math.MinInt64)}},
		{"short signed sign extension", "99 FF FF FF FF FF FF FF FF FE", RawToken{Value: int64(-2)}},
		{"short bytes", "A3 61 62 63", RawToken{Value: []byte("abc")}},
		{"short bytes empty", "A0", RawToken{Value: []byte{}}},
		{"short bytes continued", "B2 61 62", RawToken{Value: []byte("ab"), Continued: true}},
		// Medium atoms: 110 B S nnn nnnnnnnn (Tables 10 and 11).
		{"medium unsigned", "C0 01 05", RawToken{Value: uint64(5)}},
		{"medium signed", "C8 01 FE", RawToken{Value: int64(-2)}},
		{"medium bytes", "D0 02 68 69", RawToken{Value: []byte("hi")}},
		{"medium bytes continued", "D8 01 00", RawToken{Value: []byte{0x00}, Continued: true}},
		// Long atoms: 1110 00 B S and 24 bits of length (Tables 12 and 13).
		{"long unsigned", "E0 00 00 01 07", RawToken{Value: uint64(7)}},
		{"long signed", "E1 00 00 01 80", RawToken{Value: int64(-128)}},
		{"long bytes", "E2 00 00 02 68 69", RawToken{Value: []byte("hi")}},
		{"long bytes continued", "E3 00 00 01 00", RawToken{Value: []byte{0x00}, Continued: true}},
		// Empty atom (Table 14), sequence and control tokens (Table 04).
		{"Empty atom", "FF", RawToken{Value: EmptyAtom}},
		{"Start List", "F0", RawToken{Value: StartList}},
		{"End List", "F1", RawToken{Value: EndList}},
		{"Start Name", "F2", RawToken{Value: StartName}},
		{"End Name", "F3", RawToken{Value: EndName}},
		{"Call", "F8", RawToken{Value: Call}},
		{"End of Data", "F9", RawToken{Value: EndOfData}},
		{"End of Session", "FA", RawToken{Value: EndOfSession}},
		{"Start Transaction", "FB", RawToken{Value: StartTransaction}},
		{"End Transaction", "FC", RawToken{Value: EndTransaction}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeTokens(unhex(t, tc.data))
			if err != nil {
				t.Fatalf("DecodeTokens(%s) error = %v", tc.data, err)
			}
			if want := []RawToken{tc.want}; !reflect.DeepEqual(got, want) {
				t.Errorf("DecodeTokens(%s) = %#v, want %#v", tc.data, got, want)
			}
		})
	}
}

// TestDecodeTokensSequence checks the offsets of consecutive tokens, as a
// method call encodes them: a Call token, a short byte atom and an empty
// list.
//
// Ref: Core Spec §3.2.4.2 "Method Encoding".
func TestDecodeTokensSequence(t *testing.T) {
	got, err := DecodeTokens(unhex(t, "F8 A8 00 00 00 00 00 00 00 FF F0 F1"))
	if err != nil {
		t.Fatalf("DecodeTokens error = %v", err)
	}
	want := []RawToken{
		{Offset: 0, Value: Call},
		{Offset: 1, Value: []byte{0, 0, 0, 0, 0, 0, 0, 0xFF}},
		{Offset: 10, Value: StartList},
		{Offset: 11, Value: EndList},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DecodeTokens = %#v, want %#v", got, want)
	}
}

// TestDecodeTokensInvalid checks the streams that cannot be decoded. The
// error names the offset of the token, and the tokens before it are
// returned.
//
// Ref: Core Spec §3.2.2.3, Tables 04 and 07–13; §3.2.2.4.1.
func TestDecodeTokensInvalid(t *testing.T) {
	tests := []struct {
		name   string
		data   string
		offset int
	}{
		{"reserved after long atoms", "E4", 0},
		{"reserved E7", "E7", 0},
		{"reserved EF", "EF", 0},
		{"reserved F4", "F4", 0},
		{"reserved F7", "F7", 0},
		{"reserved FD", "FD", 0},
		{"reserved FE", "FE", 0},
		{"short integer of length 0", "80", 0},
		{"short signed integer of length 0", "90", 0},
		{"short continued bytes of length 0", "B0", 0},
		{"medium atom of length 0", "C0 00", 0},
		{"medium bytes of length 0", "D0 00", 0},
		{"long atom of length 0", "E0 00 00 00", 0},
		{"long bytes of length 0", "E2 00 00 00", 0},
		{"short atom truncated", "82 01", 0},
		{"medium header truncated", "D0", 0},
		{"medium atom truncated", "D0 05 61", 0},
		{"long header truncated", "E2 00 00", 0},
		{"long atom truncated", "E2 00 00 02 61", 0},
		{"unsigned beyond 64 bits", "89 01 00 00 00 00 00 00 00 00", 0},
		{"signed beyond 64 bits", "99 00 80 00 00 00 00 00 00 00", 0},
		{"signed beyond 64 bits negative", "99 FF 7F FF FF FF FF FF FF FF", 0},
		{"after other tokens", "F0 01 FF E4", 3},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := unhex(t, tc.data)
			got, err := DecodeTokens(data)
			var serr *SyntaxError
			if !errors.As(err, &serr) {
				t.Fatalf("DecodeTokens(%s) error = %v, want a *SyntaxError", tc.data, err)
			}
			if serr.Offset != tc.offset {
				t.Errorf("DecodeTokens(%s) error offset = %d, want %d", tc.data, serr.Offset, tc.offset)
			}
			if len(got) != tc.offset {
				t.Errorf("DecodeTokens(%s) returned %d tokens before the error, want %d", tc.data, len(got), tc.offset)
			}
		})
	}
}

// TestDecodeTokensCopy checks that byte atoms do not alias the stream, so
// the caller may reuse its buffer.
func TestDecodeTokensCopy(t *testing.T) {
	data := unhex(t, "A2 61 62")
	got, err := DecodeTokens(data)
	if err != nil {
		t.Fatalf("DecodeTokens error = %v", err)
	}
	data[1] = 'x'
	if v := got[0].Value.([]byte); string(v) != "ab" {
		t.Errorf("byte atom = %q after the stream changed, want %q", v, "ab")
	}
}

// FuzzDecodeTokens decodes arbitrary streams. DecodeTokens must not panic,
// must return tokens in increasing order of offset within the stream, and
// must report an error inside the stream.
func FuzzDecodeTokens(f *testing.F) {
	for _, s := range []string{
		"", "00", "7F", "81 FF", "A0", "B2 61 62", "C8 01 FE", "D0 02 68 69", "E3 00 00 01 00",
		"F8 A8 00 00 00 00 00 00 00 FF A8 00 00 00 00 00 00 FF 01 F0 F1 F9 F0 00 00 00 F1",
		"E4", "80", "D0", "E2 00 00 02 61", "89 01 00 00 00 00 00 00 00 00",
	} {
		f.Add(unhex(f, s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		toks, err := DecodeTokens(data)
		last := -1
		for _, tok := range toks {
			if tok.Offset <= last || tok.Offset >= len(data) {
				t.Fatalf("token at offset %d after offset %d in %d bytes", tok.Offset, last, len(data))
			}
			last = tok.Offset
			switch tok.Value.(type) {
			case TokenType, uint64, int64, []byte:
			default:
				t.Fatalf("token at offset %d has a value of type %T", tok.Offset, tok.Value)
			}
		}
		if err == nil {
			return
		}
		var serr *SyntaxError
		if !errors.As(err, &serr) || serr.Offset <= last || serr.Offset >= len(data) {
			t.Fatalf("error %v after the token at offset %d in %d bytes", err, last, len(data))
		}
	})
}
