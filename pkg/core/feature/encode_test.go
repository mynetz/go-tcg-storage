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
