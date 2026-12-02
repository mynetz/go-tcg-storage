// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package feature

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

// captureWDSN740 is the Level 0 Discovery response of a WD PC SN740
// SDDPNQD-1T00 (NVMe, Pyrite SSC 2), up to the end of the parameter data.
var captureWDSN740 = []byte{
	0, 0, 0, 148, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 1, 16, 12, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 2, 32, 12, 65, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	3, 3, 16, 16, 127, 254, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 4, 2, 16, 12, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 4, 4, 16, 32, 0, 0, 2, 0, 0, 0, 0, 30,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
}

// wdSN740Descriptors are the feature descriptors of captureWDSN740, read
// off the capture by hand: TPer (Table 42), Locking version 2, Pyrite SSC
// V2.00, Block SID Authentication and Supported Data Removal Mechanism.
var wdSN740Descriptors = []Descriptor{
	{Code: CodeTPer, Version: 1, Data: []byte{0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
	{Code: CodeLocking, Version: 2, Data: []byte{0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
	{Code: CodePyriteV2, Version: 1, Data: []byte{0x7F, 0xFE, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
	{Code: CodeBlockSID, Version: 1, Data: make([]byte, 12)},
	{Code: CodeDataRemoval, Version: 1, Data: append([]byte{0, 0, 2, 0, 0, 0, 0, 30}, make([]byte, 24)...)},
}

// TestEncodeLevel0Capture encodes the descriptors of a real drive, in
// reverse order, and expects the drive's bytes: header, Length field and
// descriptor order as the drive produced them.
//
// Ref: Core Spec §3.3.6.2 and §3.3.6.3, Tables 38–41.
func TestEncodeLevel0Capture(t *testing.T) {
	reversed := make([]Descriptor, len(wdSN740Descriptors))
	for i, d := range wdSN740Descriptors {
		reversed[len(reversed)-1-i] = d
	}
	got, err := EncodeLevel0(Level0Header{MinorVersion: 1}, reversed...)
	if err != nil {
		t.Fatalf("EncodeLevel0: %v", err)
	}
	if !bytes.Equal(got, captureWDSN740) {
		t.Errorf("EncodeLevel0 =\n% x\nwant\n% x", got, captureWDSN740)
	}
}

// TestParseLevel0Capture parses a real drive's response from a host
// buffer that is padded with zeros, as Discovery0 reads it.
//
// Ref: Core Spec §3.3.6.2 and §3.3.6.3, Tables 38–41.
func TestParseLevel0Capture(t *testing.T) {
	buf := make([]byte, 2048)
	copy(buf, captureWDSN740)
	hdr, descs, err := ParseLevel0(buf)
	if err != nil {
		t.Fatalf("ParseLevel0: %v", err)
	}
	if want := (Level0Header{Length: 148, MinorVersion: 1}); hdr != want {
		t.Errorf("header = %+v, want %+v", hdr, want)
	}
	if !reflect.DeepEqual(descs, wdSN740Descriptors) {
		t.Errorf("descriptors = %+v, want %+v", descs, wdSN740Descriptors)
	}
}

// TestParseLevel0Lenient covers responses that deviate from the
// specification in ways the parser tolerates.
func TestParseLevel0Lenient(t *testing.T) {
	header := func(length byte) []byte {
		b := make([]byte, 64)
		b[3] = length
		return b
	}
	tests := []struct {
		name string
		b    []byte
		want []Descriptor
	}{
		// A TPer without Level 0 Discovery data; the caller decides.
		{name: "zero length", b: header(0)},
		// A Length field that does not even cover the header.
		{name: "length inside header", b: header(20)},
		{
			// The descriptor extends past the declared parameter data but
			// fits in the buffer.
			name: "descriptor past length",
			b: append(append(header(48)[:48], 0x00, 0x01, 0x10, 0x04, 0x11, 0, 0, 0),
				make([]byte, 8)...),
			want: []Descriptor{{Code: CodeTPer, Version: 1, Data: []byte{0x11, 0, 0, 0}}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, descs, err := ParseLevel0(tc.b)
			if err != nil {
				t.Fatalf("ParseLevel0: %v", err)
			}
			if !reflect.DeepEqual(descs, tc.want) {
				t.Errorf("descriptors = %+v, want %+v", descs, tc.want)
			}
		})
	}
}

// TestParseLevel0Errors covers responses that cannot be parsed.
func TestParseLevel0Errors(t *testing.T) {
	tests := []struct {
		name string
		b    []byte
	}{
		{name: "shorter than header", b: make([]byte, Level0HeaderSize-1)},
		{name: "truncated descriptor header", b: captureWDSN740[:Level0HeaderSize+2]},
		{name: "truncated descriptor data", b: captureWDSN740[:Level0HeaderSize+10]},
		{name: "length beyond buffer", b: captureWDSN740[:len(captureWDSN740)-4]},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ParseLevel0(tc.b); !errors.Is(err, ErrInvalidLevel0) {
				t.Errorf("ParseLevel0 error = %v, want %v", err, ErrInvalidLevel0)
			}
		})
	}
}

// TestEncodeLevel0Errors covers descriptors that cannot be encoded.
//
// Ref: Core Spec §3.3.6.3.1.2 (Version), §3.3.6.3.1.3 (Length).
func TestEncodeLevel0Errors(t *testing.T) {
	tests := []struct {
		name  string
		descs []Descriptor
	}{
		{name: "version above 15", descs: []Descriptor{{Code: CodeTPer, Version: 16}}},
		{name: "length not a multiple of 4", descs: []Descriptor{{Code: CodeTPer, Data: make([]byte, 6)}}},
		{name: "length above 252", descs: []Descriptor{{Code: CodeTPer, Data: make([]byte, 256)}}},
		{name: "duplicate feature", descs: []Descriptor{{Code: CodeTPer}, {Code: CodeTPer}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := EncodeLevel0(Level0Header{}, tc.descs...); !errors.Is(err, ErrInvalidDescriptor) {
				t.Errorf("EncodeLevel0 error = %v, want %v", err, ErrInvalidDescriptor)
			}
		})
	}
}

// FuzzParseLevel0 checks that ParseLevel0 never panics, and that every
// descriptor it returns stays within the input.
func FuzzParseLevel0(f *testing.F) {
	f.Add(captureWDSN740)
	f.Add(captureWDSN740[:Level0HeaderSize+10])
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, descs, err := ParseLevel0(b)
		if err != nil {
			return
		}
		total := Level0HeaderSize
		for _, d := range descs {
			total += descriptorHeaderSize + len(d.Data)
		}
		if total > len(b) {
			t.Errorf("descriptors cover %d bytes of a %d byte input", total, len(b))
		}
	})
}
