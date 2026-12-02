// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Feature descriptor encoding
//
// Each MarshalBinary method returns the feature dependent data of its
// descriptor, from byte 4 on; Descriptor adds the code, version and length.
// The encoders write every field at the offset of its specification table
// instead of reusing the struct layouts of the Read functions, so that a
// layout mistake shows up as a mismatch between both directions.

package feature

// tperDataSize is the size of the feature dependent data of the TPer
// feature descriptor.
//
// Ref: Core Spec §3.3.6.4, Table 42.
const tperDataSize = 12

// bit returns mask if set is true, and 0 otherwise.
//
// Parameters:
//   - set: whether the flag is set.
//   - mask: the flag's bit in its byte.
//
// Returns mask or 0, so that a flag byte reads as one term per field.
func bit(set bool, mask uint8) uint8 {
	if set {
		return mask
	}
	return 0
}

// MarshalBinary encodes the feature dependent data of the TPer feature
// descriptor.
//
// Returns the 12 bytes that follow the descriptor header. The error is
// always nil; it exists to implement encoding.BinaryMarshaler.
//
// Ref: Core Spec §3.3.6.4, Table 42.
func (f *TPer) MarshalBinary() ([]byte, error) {
	b := make([]byte, tperDataSize)
	b[0] = bit(f.SyncSupported, 0x01) |
		bit(f.AsyncSupported, 0x02) |
		bit(f.AckNakSupported, 0x04) |
		bit(f.BufferMgmtSupported, 0x08) |
		bit(f.StreamingSupported, 0x10) |
		bit(f.ComIDMgmtSupported, 0x40)
	return b, nil
}
