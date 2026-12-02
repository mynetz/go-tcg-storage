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

// TestReadDataRemovalFeature decodes Supported Data Removal Mechanism
// descriptors of both versions.
//
// Ref: Pyrite SSC v2.01 §3.1.1.5, Table 7; Opal SSC v2.30 §3.1.1.6,
// Table 8.
func TestReadDataRemovalFeature(t *testing.T) {
	tests := []struct {
		name string
		body []byte
		want DataRemoval
	}{
		{
			// Captured from a WD PC SN740 (Pyrite SSC 2.01): Block Erase,
			// estimated at 30 units of 2 seconds.
			name: "WD PC SN740",
			body: []byte{
				0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x1E,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			},
			want: DataRemoval{
				SupportedMechanisms: DataRemovalBlockErase,
				Times:               [6]uint16{0, 30, 0, 0, 0, 0},
			},
		},
		{
			// Every defined field set, laid out per Opal SSC v2.30
			// Table 8, with the reserved bits 6 and 7 of bytes 6 and 7
			// set to show that they are ignored.
			name: "version 2, all fields",
			body: []byte{
				0x00,       // Byte 4: reserved
				0x03,       // Byte 5: Interrupted, Processing
				0xE7,       // Byte 6: reserved bits 7 and 6; mechanisms 5, 2, 1, 0
				0xC1,       // Byte 7: reserved bits 7 and 6; minutes for bit 0
				0x01, 0x02, // Bytes 8–9: time of bit 0
				0x03, 0x04, // Bytes 10–11: time of bit 1
				0x05, 0x06, // Bytes 12–13: time of bit 2
				0x00, 0x00, 0x00, 0x00, // Bytes 14–17: reserved in version 2
				0xFF, 0xFF, // Bytes 18–19: time of bit 5
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Bytes 20–35: reserved
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			},
			want: DataRemoval{
				OperationProcessing:  true,
				OperationInterrupted: true,
				SupportedMechanisms: DataRemovalOverwriteDataErase | DataRemovalBlockErase |
					DataRemovalCryptoErase | DataRemovalVendorSpecificErase,
				TimeInMinutes: DataRemovalOverwriteDataErase,
				Times:         [6]uint16{0x0102, 0x0304, 0x0506, 0, 0, 0xFFFF},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, err := ReadDataRemovalFeature(bytes.NewReader(tc.body))
			if err != nil {
				t.Fatalf("ReadDataRemovalFeature: %v", err)
			}
			if *f != tc.want {
				t.Errorf("ReadDataRemovalFeature = %+v, want %+v", *f, tc.want)
			}
		})
	}
}

// TestReadDataRemovalFeatureShort checks that a descriptor too short to
// hold the defined fields is an error, not a partial result.
func TestReadDataRemovalFeatureShort(t *testing.T) {
	if _, err := ReadDataRemovalFeature(bytes.NewReader(make([]byte, 15))); err == nil {
		t.Error("ReadDataRemovalFeature of 15 bytes succeeded, want an error")
	}
}
