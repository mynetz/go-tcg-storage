// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tpersock

import (
	"bytes"
	"errors"
	"testing"
)

// goldenHello is a HELLO request with a distinct value in every field,
// written field by field from the layout in the documentation of Hello.
var goldenHello = []byte{
	0x01, 0x00, // VersionMajor: 1
	0x02, 0x00, // VersionMinor: 2
	0x00, 0x00, 0x00, 0x00, // reserved
	0x0F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Features: RANGES, MBR_SHADOW, ERASE, RESET_EVENTS
	0x00, 0x10, 0x00, 0x00, // LBASize: 4096
	0x09, 0x00, 0x00, 0x00, // MaxRanges: 9
	0x89, 0x67, 0x45, 0x23, 0x01, 0x00, 0x00, 0x00, // Capacity: 0x123456789
	0x00, 0x00, 0x08, 0x00, // MaxTransfer: 512 KiB
	0x03, 0x00, 0x00, 0x00, // EraseMechanisms: ZERO, DEALLOCATE
}

// goldenHelloValue is the request that goldenHello encodes.
var goldenHelloValue = Hello{
	VersionMajor:    1,
	VersionMinor:    2,
	Features:        0x0F,
	LBASize:         4096,
	MaxRanges:       9,
	Capacity:        0x123456789,
	MaxTransfer:     512 << 10,
	EraseMechanisms: 0x03,
}

// goldenHelloReply is a HELLO reply with a distinct value in every field,
// written field by field from the layout in the documentation of
// HelloReply.
var goldenHelloReply = []byte{
	0x00, 0x00, 0x00, 0x00, // Status: SUCCESS
	0x01, 0x00, // VersionMajor: 1
	0x03, 0x00, // VersionMinor: 3
	0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Features: RANGES, ERASE
	0x03, 0x02, // SSC: 0x0203, Opal SSC V2.00
	0x00, 0x00, // reserved
	0x09, 0x00, 0x00, 0x00, // NumRanges: 9
	0x01, 0x00, 0x00, 0x00, // EraseMechanisms: ZERO
	0x00, 0x00, 0x00, 0x00, // reserved
}

// goldenHelloReplyValue is the reply that goldenHelloReply encodes.
var goldenHelloReplyValue = HelloReply{
	Status:          StatusSuccess,
	VersionMajor:    1,
	VersionMinor:    3,
	Features:        0x05,
	SSC:             0x0203,
	NumRanges:       9,
	EraseMechanisms: 0x01,
}

// TestHelloGolden encodes and decodes the golden HELLO request.
func TestHelloGolden(t *testing.T) {
	got, err := goldenHelloValue.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if !bytes.Equal(got, goldenHello) {
		t.Errorf("MarshalBinary =\n% x\nwant\n% x", got, goldenHello)
	}
	var m Hello
	if err := m.UnmarshalBinary(goldenHello); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	if m != goldenHelloValue {
		t.Errorf("UnmarshalBinary = %+v, want %+v", m, goldenHelloValue)
	}
}

// TestHelloReplyGolden encodes and decodes the golden HELLO reply.
func TestHelloReplyGolden(t *testing.T) {
	got, err := goldenHelloReplyValue.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if !bytes.Equal(got, goldenHelloReply) {
		t.Errorf("MarshalBinary =\n% x\nwant\n% x", got, goldenHelloReply)
	}
	var m HelloReply
	if err := m.UnmarshalBinary(goldenHelloReply); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	if m != goldenHelloReplyValue {
		t.Errorf("UnmarshalBinary = %+v, want %+v", m, goldenHelloReplyValue)
	}
}

// TestHelloReserved checks that the decoders ignore reserved bytes.
func TestHelloReserved(t *testing.T) {
	req := bytes.Clone(goldenHello)
	copy(req[4:8], []byte{0xFF, 0xFF, 0xFF, 0xFF})
	var m Hello
	if err := m.UnmarshalBinary(req); err != nil || m != goldenHelloValue {
		t.Errorf("Hello.UnmarshalBinary = %+v, %v, want %+v", m, err, goldenHelloValue)
	}

	reply := bytes.Clone(goldenHelloReply)
	copy(reply[18:20], []byte{0xFF, 0xFF})
	copy(reply[28:32], []byte{0xFF, 0xFF, 0xFF, 0xFF})
	var r HelloReply
	if err := r.UnmarshalBinary(reply); err != nil || r != goldenHelloReplyValue {
		t.Errorf("HelloReply.UnmarshalBinary = %+v, %v, want %+v", r, err, goldenHelloReplyValue)
	}
}

// TestHelloErrors covers HELLO payloads of the wrong length.
func TestHelloErrors(t *testing.T) {
	tests := []struct {
		name string
		p    payload
		b    []byte
	}{
		{name: "request short", p: new(Hello), b: goldenHello[:helloSize-1]},
		{name: "request long", p: new(Hello), b: append(bytes.Clone(goldenHello), 0)},
		{name: "reply short", p: new(HelloReply), b: goldenHelloReply[:helloReplySize-1]},
		{name: "reply long", p: new(HelloReply), b: append(bytes.Clone(goldenHelloReply), 0)},
		// A back end replies with the full layout whatever the status.
		{name: "reply with the status alone", p: new(HelloReply), b: []byte{0x04, 0x00, 0x00, 0x00}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.p.UnmarshalBinary(tc.b); !errors.Is(err, ErrProtocol) {
				t.Errorf("UnmarshalBinary error = %v, want %v", err, ErrProtocol)
			}
		})
	}
}
