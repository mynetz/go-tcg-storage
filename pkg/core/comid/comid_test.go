// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package comid

import (
	"bytes"
	"encoding"
	"errors"
	"reflect"
	"testing"
)

// payload is a ComID management payload that encodes and decodes itself.
type payload interface {
	encoding.BinaryMarshaler
	encoding.BinaryUnmarshaler
}

// goldenVerifyRequest is a VERIFY_COMID_VALID request for ComID 0x07FE,
// written from Table 32.
var goldenVerifyRequest = []byte{
	0x07, 0xFE, 0x00, 0x00, // Extended ComID: 0x07FE, extension 0x0000
	0x00, 0x00, 0x00, 0x01, // Request Code: VERIFY_COMID_VALID
}

// goldenStackResetRequest is a STACK_RESET request for the Extended ComID
// 0x1000/0x0001, written from Table 35.
var goldenStackResetRequest = []byte{
	0x10, 0x00, 0x00, 0x01, // Extended ComID: 0x1000, extension 0x0001
	0x00, 0x00, 0x00, 0x02, // Request Code: STACK_RESET
}

// goldenVerifyResponse is a VERIFY_COMID_VALID response for an Issued
// Extended ComID of a TPer with a real-time clock, written from Tables 33
// and 34.
var goldenVerifyResponse = []byte{
	0x07, 0xFE, 0x00, 0x00, // Extended ComID: 0x07FE, extension 0x0000
	0x00, 0x00, 0x00, 0x01, // Request Code: VERIFY_COMID_VALID
	0x00, 0x00, // Reserved
	0x00, 0x22, // Available Data Length: 34
	0x00, 0x00, 0x00, 0x02, // State: Issued
	0x07, 0xEA, 0x0C, 0x02, 0x0C, 0x22, 0x38, 0x03, 0x15, 0x00, // Allocated: 2026-12-02 12:34:56.789
	0x07, 0xEA, 0x0C, 0x02, 0x0D, 0x22, 0x38, 0x03, 0x15, 0x00, // Expiry: 2026-12-02 13:34:56.789
	0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x00, 0x04, 0x00, // SinceReset: 01:02:03.004
}

// goldenVerifyData is the data that goldenVerifyResponse carries.
var goldenVerifyData = VerifyComIDValid{
	State:      StateIssued,
	Allocated:  Time{Year: 2026, Month: 12, Day: 2, Hour: 12, Minute: 34, Second: 56, Fraction: 789},
	Expiry:     Time{Year: 2026, Month: 12, Day: 2, Hour: 13, Minute: 34, Second: 56, Fraction: 789},
	SinceReset: Time{Hour: 1, Minute: 2, Second: 3, Fraction: 4},
}

// goldenStackResetResponse is a successful STACK_RESET response for the
// Extended ComID 0x1000/0x0001, written from Table 36.
var goldenStackResetResponse = []byte{
	0x10, 0x00, 0x00, 0x01, // Extended ComID: 0x1000, extension 0x0001
	0x00, 0x00, 0x00, 0x02, // Request Code: STACK_RESET
	0x00, 0x00, // Reserved
	0x00, 0x04, // Available Data Length: 4
	0x00, 0x00, 0x00, 0x00, // Success
}

// goldenPending is the "Pending" response to a STACK_RESET in progress,
// written from Table 37.
var goldenPending = []byte{
	0x10, 0x00, 0x00, 0x01, // Extended ComID: 0x1000, extension 0x0001
	0x00, 0x00, 0x00, 0x02, // Request Code: STACK_RESET
	0x00, 0x00, // Reserved
	0x00, 0x00, // Available Data Length: 0
}

// goldenNoResponse is "No Response Available" without a preceding
// HANDLE_COMID_REQUEST, written from Table 31: all fields are zero.
var goldenNoResponse = make([]byte, 12)

// TestExtendedComIDGolden encodes and decodes the payload of GET_COMID.
//
// Ref: Core Spec §3.3.3.1; §3.3.4.3.1, Table 28.
func TestExtendedComIDGolden(t *testing.T) {
	golden := []byte{0x10, 0x00, 0xAB, 0xCD}
	want := ExtendedComID{ComID: 0x1000, Extension: 0xABCD}
	got, err := want.MarshalBinary()
	if err != nil || !bytes.Equal(got, golden) {
		t.Errorf("MarshalBinary = % x, %v, want % x", got, err, golden)
	}
	var e ExtendedComID
	if err := e.UnmarshalBinary(golden); err != nil || e != want {
		t.Errorf("UnmarshalBinary = %+v, %v, want %+v", e, err, want)
	}
	for _, b := range [][]byte{golden[:3], append(bytes.Clone(golden), 0)} {
		if err := e.UnmarshalBinary(b); !errors.Is(err, ErrInvalidPayload) {
			t.Errorf("UnmarshalBinary(% x) error = %v, want %v", b, err, ErrInvalidPayload)
		}
	}
}

// TestRequestGolden encodes and decodes the two requests of
// HANDLE_COMID_REQUEST.
//
// Ref: Core Spec §3.3.4.7.4, Table 32; §3.3.4.7.5, Table 35.
func TestRequestGolden(t *testing.T) {
	tests := []struct {
		name   string
		golden []byte
		want   Request
	}{
		{
			name:   "VERIFY_COMID_VALID",
			golden: goldenVerifyRequest,
			want:   Request{ExtendedComID: ExtendedComID{ComID: 0x07FE}, Code: RequestVerifyComIDValid},
		},
		{
			name:   "STACK_RESET",
			golden: goldenStackResetRequest,
			want:   Request{ExtendedComID: ExtendedComID{ComID: 0x1000, Extension: 0x0001}, Code: RequestStackReset},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.want.MarshalBinary()
			if err != nil || !bytes.Equal(got, tc.golden) {
				t.Errorf("MarshalBinary = % x, %v, want % x", got, err, tc.golden)
			}
			// A host sends the request in a padded buffer, as go-tcg-storage
			// sends 512 bytes.
			padded := make([]byte, 512)
			copy(padded, tc.golden)
			var r Request
			if err := r.UnmarshalBinary(padded); err != nil || r != tc.want {
				t.Errorf("UnmarshalBinary = %+v, %v, want %+v", r, err, tc.want)
			}
		})
	}
}

// TestRequestShort checks that an IF-SEND of fewer than 8 bytes holds no
// request.
//
// Ref: Core Spec §3.3.4.7.5.
func TestRequestShort(t *testing.T) {
	var r Request
	if err := r.UnmarshalBinary(goldenVerifyRequest[:7]); !errors.Is(err, ErrInvalidPayload) {
		t.Errorf("UnmarshalBinary error = %v, want %v", err, ErrInvalidPayload)
	}
}

// TestResponseGolden encodes and decodes the responses of
// GET_COMID_RESPONSE, and the data they carry.
//
// Ref: Core Spec §3.3.4.7.3, Table 31; Tables 33, 34, 36 and 37.
func TestResponseGolden(t *testing.T) {
	verifyData, err := goldenVerifyData.MarshalBinary()
	if err != nil {
		t.Fatalf("VerifyComIDValid.MarshalBinary: %v", err)
	}
	tests := []struct {
		name   string
		golden []byte
		want   Response
	}{
		{
			name:   "VERIFY_COMID_VALID",
			golden: goldenVerifyResponse,
			want: Response{
				ExtendedComID: ExtendedComID{ComID: 0x07FE},
				Code:          RequestVerifyComIDValid,
				Data:          verifyData,
			},
		},
		{
			name:   "STACK_RESET",
			golden: goldenStackResetResponse,
			want: Response{
				ExtendedComID: ExtendedComID{ComID: 0x1000, Extension: 0x0001},
				Code:          RequestStackReset,
				Data:          []byte{0x00, 0x00, 0x00, 0x00},
			},
		},
		{
			name:   "Pending",
			golden: goldenPending,
			want: Response{
				ExtendedComID: ExtendedComID{ComID: 0x1000, Extension: 0x0001},
				Code:          RequestStackReset,
				Data:          []byte{},
			},
		},
		{name: "No Response Available", golden: goldenNoResponse, want: Response{Data: []byte{}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.want.MarshalBinary()
			if err != nil || !bytes.Equal(got, tc.golden) {
				t.Errorf("MarshalBinary =\n% x, %v\nwant\n% x", got, err, tc.golden)
			}
			// A host reads the response into a buffer padded with zeros.
			padded := make([]byte, 512)
			copy(padded, tc.golden)
			var r Response
			if err := r.UnmarshalBinary(padded); err != nil || !reflect.DeepEqual(r, tc.want) {
				t.Errorf("UnmarshalBinary = %+v, %v, want %+v", r, err, tc.want)
			}
		})
	}

	var v VerifyComIDValid
	if err := v.UnmarshalBinary(goldenVerifyResponse[12:]); err != nil || v != goldenVerifyData {
		t.Errorf("VerifyComIDValid.UnmarshalBinary = %+v, %v, want %+v", v, err, goldenVerifyData)
	}
	var s StackResetStatus
	if err := s.UnmarshalBinary(goldenStackResetResponse[12:]); err != nil || s != StackResetSuccess {
		t.Errorf("StackResetStatus.UnmarshalBinary = %v, %v, want %v", s, err, StackResetSuccess)
	}
}

// TestResponseCopiesData checks that decoded data does not share memory
// with the host buffer, which the caller may reuse.
func TestResponseCopiesData(t *testing.T) {
	buf := bytes.Clone(goldenStackResetResponse)
	var r Response
	if err := r.UnmarshalBinary(buf); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	buf[15] = 0x01
	if !bytes.Equal(r.Data, []byte{0, 0, 0, 0}) {
		t.Errorf("Data changed with the buffer: % x", r.Data)
	}
}

// TestDecodeErrors covers payloads that cannot be decoded.
func TestDecodeErrors(t *testing.T) {
	beyond := make([]byte, 512)
	copy(beyond, goldenVerifyResponse)
	beyond[10], beyond[11] = 0xFF, 0xFF
	tests := []struct {
		name string
		p    payload
		b    []byte
	}{
		{name: "response shorter than the header", p: new(Response), b: goldenNoResponse[:11]},
		{name: "response data cut short", p: new(Response), b: goldenVerifyResponse[:45]},
		// A response that announces more data than the host buffer holds.
		{name: "response data beyond the buffer", p: new(Response), b: beyond},
		{name: "VERIFY_COMID_VALID data short", p: new(VerifyComIDValid), b: goldenVerifyResponse[12:45]},
		{name: "VERIFY_COMID_VALID data long", p: new(VerifyComIDValid), b: append(bytes.Clone(goldenVerifyResponse[12:]), 0)},
		{name: "STACK_RESET data empty", p: new(StackResetStatus), b: nil},
		{name: "STACK_RESET data long", p: new(StackResetStatus), b: make([]byte, 5)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.p.UnmarshalBinary(tc.b); !errors.Is(err, ErrInvalidPayload) {
				t.Errorf("UnmarshalBinary error = %v, want %v", err, ErrInvalidPayload)
			}
		})
	}
}

// TestResponseTooLong checks that data beyond the Available Data Length
// field is not encoded.
func TestResponseTooLong(t *testing.T) {
	if _, err := (Response{Data: make([]byte, 1<<16)}).MarshalBinary(); !errors.Is(err, ErrInvalidPayload) {
		t.Errorf("MarshalBinary error = %v, want %v", err, ErrInvalidPayload)
	}
}

// TestStrings checks the names of states and request codes.
func TestStrings(t *testing.T) {
	tests := []struct {
		got  string
		want string
	}{
		{StateInvalid.String(), "Invalid"},
		{StateInactive.String(), "Inactive"},
		{StateIssued.String(), "Issued"},
		{StateAssociated.String(), "Associated"},
		{State(4).String(), "state 4"},
		{RequestNone.String(), "no request"},
		{RequestVerifyComIDValid.String(), "VERIFY_COMID_VALID"},
		{RequestStackReset.String(), "STACK_RESET"},
		{RequestCode(3).String(), "request 0x00000003"},
	}
	for _, tc := range tests {
		if tc.got != tc.want {
			t.Errorf("got %q, want %q", tc.got, tc.want)
		}
	}
}

// payloadTypes returns a new, empty value of every payload type, for
// FuzzPayloads.
func payloadTypes() []payload {
	return []payload{
		new(ExtendedComID),
		new(Request),
		new(Response),
		new(VerifyComIDValid),
		new(StackResetStatus),
	}
}

// FuzzPayloads decodes arbitrary bytes as every payload type. A decoder
// must never panic, and whatever it accepts must encode and decode to the
// same value again; reserved bytes and padding may change.
func FuzzPayloads(f *testing.F) {
	for _, b := range [][]byte{
		goldenVerifyRequest, goldenStackResetRequest, goldenVerifyResponse,
		goldenStackResetResponse, goldenPending, goldenNoResponse,
	} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for i, p := range payloadTypes() {
			if err := p.UnmarshalBinary(b); err != nil {
				continue
			}
			enc, err := p.MarshalBinary()
			if err != nil {
				t.Fatalf("%T.MarshalBinary: %v", p, err)
			}
			again := payloadTypes()[i]
			if err := again.UnmarshalBinary(enc); err != nil {
				t.Fatalf("%T.UnmarshalBinary of its own encoding: %v", p, err)
			}
			if !reflect.DeepEqual(again, p) {
				t.Errorf("%T round trip = %+v, want %+v", p, again, p)
			}
		}
	})
}
