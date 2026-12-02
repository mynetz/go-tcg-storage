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

import "encoding/binary"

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

// lockingDataSize is the size of the feature dependent data of the Locking
// feature descriptor.
//
// Ref: Core Spec §3.3.6.5, Table 43.
const lockingDataSize = 12

// MarshalBinary encodes the feature dependent data of the Locking feature
// descriptor.
//
// Returns the 12 bytes that follow the descriptor header. The error is
// always nil; it exists to implement encoding.BinaryMarshaler.
//
// MBRShadowing is written inverted, as the MBR Shadowing Not Supported bit
// that version 2 of the descriptor defines, matching ReadLockingFeature.
// Version 1 reserves that bit, so a version 1 descriptor needs
// MBRShadowing set to encode a zero there.
//
// Ref: Core Spec §3.3.6.5, Table 43; Pyrite SSC v2.01 §3.1.1.3, Table 5.
func (f *Locking) MarshalBinary() ([]byte, error) {
	b := make([]byte, lockingDataSize)
	b[0] = bit(f.LockingSupported, 0x01) |
		bit(f.LockingEnabled, 0x02) |
		bit(f.Locked, 0x04) |
		bit(f.MediaEncryption, 0x08) |
		bit(f.MBREnabled, 0x10) |
		bit(f.MBRDone, 0x20) |
		bit(!f.MBRShadowing, 0x40)
	return b, nil
}

// pyriteDataSize is the size of the feature dependent data of the Pyrite
// SSC feature descriptor.
//
// Ref: Pyrite SSC v2.01 §3.1.1.4, Table 6.
const pyriteDataSize = 16

// MarshalBinary encodes the feature dependent data of the Pyrite SSC V2.00
// feature descriptor.
//
// Returns the 16 bytes that follow the descriptor header. The error is
// always nil; it exists to implement encoding.BinaryMarshaler.
//
// Ref: Pyrite SSC v2.01 §3.1.1.4, Table 6.
func (f *PyriteV2) MarshalBinary() ([]byte, error) {
	b := make([]byte, pyriteDataSize)
	// Offsets are relative to byte 4 of the descriptor; bytes 8 to 12 and
	// 15 to 19 are reserved.
	binary.BigEndian.PutUint16(b[0:2], f.BaseComID)
	binary.BigEndian.PutUint16(b[2:4], f.NumComID)
	b[9] = f.InitialCPINSIDIndicator
	b[10] = f.BehaviorCPINSIDuponTPerRevert
	return b, nil
}

// dataRemovalDataSize is the size of the feature dependent data of the
// Supported Data Removal Mechanism feature descriptor.
//
// Ref: Pyrite SSC v2.01 §3.1.1.5, Table 7; Opal SSC v2.30 §3.1.1.6,
// Table 8.
const dataRemovalDataSize = 32

// MarshalBinary encodes the feature dependent data of the Supported Data
// Removal Mechanism feature descriptor.
//
// Returns the 32 bytes that follow the descriptor header. The error is
// always nil; it exists to implement encoding.BinaryMarshaler.
//
// Bits of SupportedMechanisms and TimeInMinutes beyond the six defined
// mechanisms are reserved and written as zero. OperationInterrupted
// exists from version 2 of the descriptor on; for version 1 it must be
// false.
//
// Ref: Pyrite SSC v2.01 §3.1.1.5, Table 7; Opal SSC v2.30 §3.1.1.6,
// Table 8.
func (f *DataRemoval) MarshalBinary() ([]byte, error) {
	b := make([]byte, dataRemovalDataSize)
	// Offsets are relative to byte 4 of the descriptor, which is reserved,
	// like bytes 20 to 35.
	b[1] = bit(f.OperationProcessing, 0x01) | bit(f.OperationInterrupted, 0x02)
	b[2] = uint8(f.SupportedMechanisms & dataRemovalMechanismMask)
	b[3] = uint8(f.TimeInMinutes & dataRemovalMechanismMask)
	for i, t := range f.Times {
		binary.BigEndian.PutUint16(b[4+2*i:], t)
	}
	return b, nil
}
