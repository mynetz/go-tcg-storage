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
