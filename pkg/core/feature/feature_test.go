// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package feature

import (
	"bytes"
	"testing"
)

// pyriteBody is the feature dependent data (descriptor bytes 4 to 19) of a
// Pyrite SSC feature descriptor, laid out as in Table 6 of both Pyrite
// SSC v1.00 and v2.01 §3.1.1.4.
//
// The C_PIN_SID fields carry the marker values 0xAA and 0xBB instead of
// the 0x00 the specifications require, so that a decoder reading at the
// wrong offset picks up a reserved zero byte or the other marker and the
// test notices. Captures from real drives cannot show this: their
// C_PIN_SID fields are zero, like the reserved bytes around them.
var pyriteBody = []byte{
	0x07, 0xFE, // Base ComID
	0x00, 0x01, // Number of ComIDs
	0x00, 0x00, 0x00, 0x00, 0x00, // Bytes 8–12: reserved
	0xAA,                         // Byte 13: Initial C_PIN_SID PIN Indicator
	0xBB,                         // Byte 14: Behavior of C_PIN_SID PIN upon TPer Revert
	0x00, 0x00, 0x00, 0x00, 0x00, // Bytes 15–19: reserved
}

// TestReadPyriteV1Feature checks that the C_PIN_SID fields are read from
// bytes 13 and 14 of the descriptor.
//
// Ref: Pyrite SSC v1.00 §3.1.1.4, Table 6.
func TestReadPyriteV1Feature(t *testing.T) {
	f, err := ReadPyriteV1Feature(bytes.NewReader(pyriteBody))
	if err != nil {
		t.Fatalf("ReadPyriteV1Feature: %v", err)
	}
	want := PyriteV1{
		CommonSSC:                     CommonSSC{BaseComID: 0x07FE, NumComID: 1},
		InitialCPINSIDIndicator:       0xAA,
		BehaviorCPINSIDuponTPerRevert: 0xBB,
	}
	if *f != want {
		t.Errorf("ReadPyriteV1Feature = %+v, want %+v", *f, want)
	}
}

// TestReadPyriteV2Feature checks that the C_PIN_SID fields are read from
// bytes 13 and 14 of the descriptor.
//
// Ref: Pyrite SSC v2.01 §3.1.1.4, Table 6.
func TestReadPyriteV2Feature(t *testing.T) {
	f, err := ReadPyriteV2Feature(bytes.NewReader(pyriteBody))
	if err != nil {
		t.Fatalf("ReadPyriteV2Feature: %v", err)
	}
	want := PyriteV2{
		CommonSSC:                     CommonSSC{BaseComID: 0x07FE, NumComID: 1},
		InitialCPINSIDIndicator:       0xAA,
		BehaviorCPINSIDuponTPerRevert: 0xBB,
	}
	if *f != want {
		t.Errorf("ReadPyriteV2Feature = %+v, want %+v", *f, want)
	}
}
