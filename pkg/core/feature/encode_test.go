// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package feature

import (
	"bytes"
	"testing"
)

// TestTPerMarshalBinary encodes TPer feature descriptors and decodes them
// again.
//
// Ref: Core Spec §3.3.6.4, Table 42.
func TestTPerMarshalBinary(t *testing.T) {
	tests := []struct {
		name string
		f    TPer
		want []byte
	}{
		{
			// The value every captured drive reports, e.g. a WD PC SN740.
			name: "sync and streaming",
			f:    TPer{SyncSupported: true, StreamingSupported: true},
			want: []byte{0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		},
		{
			// Bits 5 and 7 are reserved.
			name: "all flags",
			f: TPer{
				SyncSupported:       true,
				AsyncSupported:      true,
				AckNakSupported:     true,
				BufferMgmtSupported: true,
				StreamingSupported:  true,
				ComIDMgmtSupported:  true,
			},
			want: []byte{0x5F, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.f.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary: %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Errorf("MarshalBinary = % x, want % x", got, tc.want)
			}
			back, err := ReadTPerFeature(bytes.NewReader(got))
			if err != nil {
				t.Fatalf("ReadTPerFeature: %v", err)
			}
			if *back != tc.f {
				t.Errorf("ReadTPerFeature = %+v, want %+v", *back, tc.f)
			}
		})
	}
}

// TestLockingMarshalBinary encodes Locking feature descriptors and decodes
// them again.
//
// Ref: Core Spec §3.3.6.5, Table 43; Pyrite SSC v2.01 §3.1.1.3, Table 5.
func TestLockingMarshalBinary(t *testing.T) {
	tests := []struct {
		name string
		f    Locking
		want []byte
	}{
		{
			// A Pyrite drive without MBR shadowing in its factory state,
			// as a WD PC SN740 reports it (version 2).
			name: "pyrite factory state",
			f:    Locking{LockingSupported: true},
			want: []byte{0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		},
		{
			// A locked Opal drive with MBR shadowing, as a Samsung SSD 860
			// EVO reports it (version 1).
			name: "opal locked",
			f: Locking{
				LockingSupported: true,
				LockingEnabled:   true,
				Locked:           true,
				MediaEncryption:  true,
				MBREnabled:       true,
				MBRShadowing:     true,
			},
			want: []byte{0x1F, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		},
		{
			name: "mbr done",
			f: Locking{
				LockingSupported: true,
				LockingEnabled:   true,
				MBREnabled:       true,
				MBRDone:          true,
				MBRShadowing:     true,
			},
			want: []byte{0x33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.f.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary: %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Errorf("MarshalBinary = % x, want % x", got, tc.want)
			}
			back, err := ReadLockingFeature(bytes.NewReader(got))
			if err != nil {
				t.Fatalf("ReadLockingFeature: %v", err)
			}
			if *back != tc.f {
				t.Errorf("ReadLockingFeature = %+v, want %+v", *back, tc.f)
			}
		})
	}
}

// TestPyriteV2MarshalBinary encodes Pyrite SSC V2.00 feature descriptors
// and decodes them again.
//
// Ref: Pyrite SSC v2.01 §3.1.1.4, Table 6.
func TestPyriteV2MarshalBinary(t *testing.T) {
	tests := []struct {
		name string
		f    PyriteV2
		want []byte
	}{
		{
			// As a WD PC SN740 reports it.
			name: "WD PC SN740",
			f:    PyriteV2{CommonSSC: CommonSSC{BaseComID: 0x7FFE, NumComID: 1}},
			want: []byte{0x7F, 0xFE, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		},
		{
			// The marker values of pyriteBody land in bytes 13 and 14.
			name: "C_PIN_SID markers",
			f: PyriteV2{
				CommonSSC:                     CommonSSC{BaseComID: 0x07FE, NumComID: 1},
				InitialCPINSIDIndicator:       0xAA,
				BehaviorCPINSIDuponTPerRevert: 0xBB,
			},
			want: pyriteBody,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.f.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary: %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Errorf("MarshalBinary = % x, want % x", got, tc.want)
			}
			back, err := ReadPyriteV2Feature(bytes.NewReader(got))
			if err != nil {
				t.Fatalf("ReadPyriteV2Feature: %v", err)
			}
			if *back != tc.f {
				t.Errorf("ReadPyriteV2Feature = %+v, want %+v", *back, tc.f)
			}
		})
	}
}

// TestDataRemovalMarshalBinary encodes Supported Data Removal Mechanism
// feature descriptors and decodes them again.
//
// Ref: Pyrite SSC v2.01 §3.1.1.5, Table 7; Opal SSC v2.30 §3.1.1.6,
// Table 8.
func TestDataRemovalMarshalBinary(t *testing.T) {
	tests := []struct {
		name string
		f    DataRemoval
		want []byte
	}{
		{
			// As a WD PC SN740 reports it (version 1).
			name: "WD PC SN740",
			f: DataRemoval{
				SupportedMechanisms: DataRemovalBlockErase,
				Times:               [6]uint16{0, 30, 0, 0, 0, 0},
			},
			want: append([]byte{0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x1E},
				make([]byte, 24)...),
		},
		{
			// Every defined field of version 2 set.
			name: "version 2, all fields",
			f: DataRemoval{
				OperationProcessing:  true,
				OperationInterrupted: true,
				SupportedMechanisms: DataRemovalOverwriteDataErase | DataRemovalBlockErase |
					DataRemovalCryptoErase | DataRemovalVendorSpecificErase,
				TimeInMinutes: DataRemovalOverwriteDataErase,
				Times:         [6]uint16{0x0102, 0x0304, 0x0506, 0, 0, 0xFFFF},
			},
			want: append([]byte{
				0x00, 0x03, 0x27, 0x01,
				0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF,
			}, make([]byte, 16)...),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.f.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary: %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Errorf("MarshalBinary = % x, want % x", got, tc.want)
			}
			back, err := ReadDataRemovalFeature(bytes.NewReader(got))
			if err != nil {
				t.Fatalf("ReadDataRemovalFeature: %v", err)
			}
			if *back != tc.f {
				t.Errorf("ReadDataRemovalFeature = %+v, want %+v", *back, tc.f)
			}
		})
	}
}

// TestDataRemovalMarshalBinaryReserved checks that reserved mechanism bits
// are written as zero.
func TestDataRemovalMarshalBinaryReserved(t *testing.T) {
	f := DataRemoval{SupportedMechanisms: 0xC1, TimeInMinutes: 0xC0}
	got, err := f.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if got[2] != 0x01 || got[3] != 0x00 {
		t.Errorf("mechanism bytes = % x, want 01 00", got[2:4])
	}
}
