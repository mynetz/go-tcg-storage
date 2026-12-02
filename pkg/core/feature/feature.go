// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// "Feature" encoding/decoding

package feature

import (
	"encoding/binary"
	"io"
)

type FeatureCode uint16

const (
	CodeTPer                           FeatureCode = 0x0001
	CodeLocking                        FeatureCode = 0x0002
	CodeGeometry                       FeatureCode = 0x0003
	CodeSecureMsg                      FeatureCode = 0x0004
	CodeEnterprise                     FeatureCode = 0x0100
	CodeOpalV1                         FeatureCode = 0x0200
	CodeSingleUser                     FeatureCode = 0x0201
	CodeDataStore                      FeatureCode = 0x0202
	CodeOpalV2                         FeatureCode = 0x0203
	CodeOpalite                        FeatureCode = 0x0301
	CodePyriteV1                       FeatureCode = 0x0302
	CodePyriteV2                       FeatureCode = 0x0303
	CodeRubyV1                         FeatureCode = 0x0304
	CodeLockingLBA                     FeatureCode = 0x0401
	CodeBlockSID                       FeatureCode = 0x0402
	CodeNamespaceLocking               FeatureCode = 0x0403
	CodeDataRemoval                    FeatureCode = 0x0404
	CodeNamespaceGeometry              FeatureCode = 0x0405
	CodeShadowMBRForMultipleNamespaces FeatureCode = 0x0407
	CodeSeagatePorts                   FeatureCode = 0xC001
)

type TPer struct {
	SyncSupported       bool
	AsyncSupported      bool
	AckNakSupported     bool
	BufferMgmtSupported bool
	StreamingSupported  bool
	ComIDMgmtSupported  bool
}

type Locking struct {
	LockingSupported bool
	LockingEnabled   bool
	Locked           bool
	MediaEncryption  bool
	MBREnabled       bool
	MBRDone          bool
	MBRShadowing     bool
}

type CommonSSC struct {
	BaseComID uint16
	NumComID  uint16
}

type Geometry struct {
	Align                bool
	LogicalBlockSize     uint32
	AlignmentGranularity uint64
	LowestAlignedLBA     uint64
}

type SecureMsg struct {
	// TODO
}

type Enterprise struct {
	CommonSSC
	RangeCrossingBehavior bool
}

type OpalV1 struct {
	// TODO
}
type SingleUser struct {
	NumberLockingObjectsSupported uint32
	Policy                        bool
	Any                           bool
	All                           bool
}
type DataStore struct {
	// TODO
}

type OpalV2 struct {
	CommonSSC
	RangeCrossingBehavior         bool
	NumLockingSPAdminSupported    uint16
	NumLockingSPUserSupported     uint16
	InitialCPINSIDIndicator       uint8
	BehaviorCPINSIDuponTPerRevert uint8
}

type Opalite struct {
	// TODO
}

// PyriteV1 is the feature dependent data of the Pyrite SSC V1.00 feature
// descriptor (feature code 0x0302).
//
// The layout matches the descriptor from byte 4 on: bytes 8 to 12 are
// reserved for future common SSC parameters, so the C_PIN_SID fields are
// bytes 13 and 14.
//
// Ref: Pyrite SSC v1.00 §3.1.1.4 "Pyrite SSC Feature", Table 6.
type PyriteV1 struct {
	CommonSSC
	_                             [5]byte
	InitialCPINSIDIndicator       uint8
	BehaviorCPINSIDuponTPerRevert uint8
}

// PyriteV2 is the feature dependent data of the Pyrite SSC V2.00 feature
// descriptor (feature code 0x0303).
//
// The layout matches the descriptor from byte 4 on: bytes 8 to 12 are
// reserved for future common SSC parameters, so the C_PIN_SID fields are
// bytes 13 and 14.
//
// Ref: Pyrite SSC v2.01 §3.1.1.4 "Pyrite SSC V2.00 Feature", Table 6.
type PyriteV2 struct {
	CommonSSC
	_                             [5]byte
	InitialCPINSIDIndicator       uint8
	BehaviorCPINSIDuponTPerRevert uint8
}

// 3.1.1.5 Ruby SSC V1.00 Feature (Feature Code = 0x0304)
type RubyV1 struct {
	CommonSSC
	RangeCrossingBehavior         bool
	NumLockingSPAdminSupported    uint16
	NumLockingSPUserSupported     uint16
	InitialCPINSIDIndicator       uint8
	BehaviorCPINSIDuponTPerRevert uint8
}
type LockingLBA struct {
	// TODO
}

type BlockSID struct {
	LockingSPFreezeLockState      bool
	LockingSPFreezeLockSupported  bool
	SIDAuthenticationBlockedState bool
	SIDValueState                 bool
	HardwareReset                 bool
}

type NamespaceLocking struct {
	Range_C                   bool
	Range_P                   bool
	SUM_C                     bool
	MaximumKeyCount           uint32
	UnusedKeyCount            uint32
	MaximumRangesPerNamespace uint32
}

// DataRemovalMechanism is a set of data removal mechanisms, one bit per
// mechanism.
//
// Ref: Pyrite SSC v2.01 §3.1.1.5.2, Table 8; Opal SSC v2.30 §3.1.1.6.3,
// Table 10.
type DataRemovalMechanism uint8

const (
	DataRemovalOverwriteDataErase  DataRemovalMechanism = 1 << 0 // Ref: Pyrite SSC v2.01 Table 8, bit 0 "Overwrite Data Erase"
	DataRemovalBlockErase          DataRemovalMechanism = 1 << 1 // Ref: Pyrite SSC v2.01 Table 8, bit 1 "Block Erase"
	DataRemovalCryptoErase         DataRemovalMechanism = 1 << 2 // Ref: Pyrite SSC v2.01 Table 8, bit 2 "Crypto Erase"
	DataRemovalUnmap               DataRemovalMechanism = 1 << 3 // Ref: Pyrite SSC v2.01 Table 8, bit 3 "Unmap"
	DataRemovalResetWritePointers  DataRemovalMechanism = 1 << 4 // Ref: Pyrite SSC v2.01 Table 8, bit 4 "Reset Write Pointers"
	DataRemovalVendorSpecificErase DataRemovalMechanism = 1 << 5 // Ref: Pyrite SSC v2.01 Table 8, bit 5 "Vendor Specific Erase"

	// dataRemovalMechanismMask covers the defined mechanism bits; bits 6
	// and 7 are reserved.
	dataRemovalMechanismMask DataRemovalMechanism = 0x3F
)

// DataRemoval is the feature dependent data of the Supported Data Removal
// Mechanism feature descriptor (feature code 0x0404).
//
// Version 1 of the descriptor is defined by Pyrite; version 2 adds the
// Data Removal Operation Interrupted bit and is defined by Opal 2.30,
// which also reserves the removal times of mechanism bits 3 and 4. A
// field that a version does not define reads as zero.
//
// Ref: Pyrite SSC v2.01 §3.1.1.5, Table 7; Opal SSC v2.30 §3.1.1.6,
// Table 8.
type DataRemoval struct {
	// OperationProcessing is set while the TPer performs a data removal
	// operation such as Revert or RevertSP.
	OperationProcessing bool
	// OperationInterrupted is set when a data removal operation was
	// interrupted, e.g. by a power loss (version 2 only).
	OperationInterrupted bool
	// SupportedMechanisms holds the data removal mechanisms the TPer
	// supports.
	SupportedMechanisms DataRemovalMechanism
	// TimeInMinutes holds the mechanisms whose removal time in Times is
	// counted in units of 2 minutes; the others count in units of 2
	// seconds. This is the Data Removal Time Format field.
	TimeInMinutes DataRemovalMechanism
	// Times holds the estimated removal time of mechanism bit 0 to 5, in
	// the unit TimeInMinutes selects. 0 means not reported, and 65535
	// means more than 131068 units.
	Times [6]uint16
}
type NamespaceGeometry struct {
	// TODO
}

type SeagatePort struct {
	PortIdentifier int32
	PortLocked     uint8
}

type ShadowMBRForMultipleNamespaces struct {
	ANS_C bool
}

type SeagatePorts struct {
	Ports []SeagatePort
}

func ReadTPerFeature(rdr io.Reader) (*TPer, error) {
	f := &TPer{}
	var raw uint8
	if err := binary.Read(rdr, binary.BigEndian, &raw); err != nil {
		return nil, err
	}
	f.SyncSupported = raw&0x1 > 0
	f.AsyncSupported = raw&0x2 > 0
	f.AckNakSupported = raw&0x4 > 0
	f.BufferMgmtSupported = raw&0x8 > 0
	f.StreamingSupported = raw&0x10 > 0
	f.ComIDMgmtSupported = raw&0x40 > 0
	return f, nil
}

func ReadLockingFeature(rdr io.Reader) (*Locking, error) {
	f := &Locking{}
	var raw uint8
	if err := binary.Read(rdr, binary.BigEndian, &raw); err != nil {
		return nil, err
	}
	f.LockingSupported = raw&0x1 > 0
	f.LockingEnabled = raw&0x2 > 0
	f.Locked = raw&0x4 > 0
	f.MediaEncryption = raw&0x8 > 0
	f.MBREnabled = raw&0x10 > 0
	f.MBRDone = raw&0x20 > 0
	// If MBR Shadowing feature is absent (i.e., is not supported), then this bit SHALL be 1.
	f.MBRShadowing = raw&0x40 < 1
	return f, nil
}

func ReadGeometryFeature(rdr io.Reader) (*Geometry, error) {
	d := struct {
		Align                uint8
		_                    [7]byte
		LogicalBlockSize     uint32
		AlignmentGranularity uint64
		LowestAlignedLBA     uint64
	}{}
	if err := binary.Read(rdr, binary.BigEndian, &d); err != nil {
		return nil, err
	}
	return &Geometry{
		Align:                d.Align&0x1 > 0,
		LogicalBlockSize:     d.LogicalBlockSize,
		AlignmentGranularity: d.AlignmentGranularity,
		LowestAlignedLBA:     d.LowestAlignedLBA,
	}, nil
}

func ReadSecureMsgFeature(rdr io.Reader) (*SecureMsg, error) {
	f := &SecureMsg{}
	return f, nil
}

func ReadEnterpriseFeature(rdr io.Reader) (*Enterprise, error) {
	f := &Enterprise{}
	if err := binary.Read(rdr, binary.BigEndian, f); err != nil {
		return nil, err
	}
	return f, nil
}

func ReadOpalV1Feature(rdr io.Reader) (*OpalV1, error) {
	f := &OpalV1{}
	return f, nil
}

func ReadSingleUserFeature(rdr io.Reader) (*SingleUser, error) {
	d := struct {
		NumberOfLockingObjectsSupported uint32
		Policy                          uint8
		_                               [7]byte
	}{}
	if err := binary.Read(rdr, binary.BigEndian, &d); err != nil {
		return nil, err
	}
	return &SingleUser{
		NumberLockingObjectsSupported: d.NumberOfLockingObjectsSupported,
		Policy:                        d.Policy&0x4 > 0,
		All:                           d.Policy&0x2 > 0,
		Any:                           d.Policy&0x1 > 0,
	}, nil
}

func ReadDataStoreFeature(rdr io.Reader) (*DataStore, error) {
	f := &DataStore{}
	return f, nil
}

func ReadOpalV2Feature(rdr io.Reader) (*OpalV2, error) {
	f := &OpalV2{}
	if err := binary.Read(rdr, binary.BigEndian, f); err != nil {
		return nil, err
	}
	return f, nil
}

func ReadOpaliteFeature(rdr io.Reader) (*Opalite, error) {
	f := &Opalite{}
	return f, nil
}

func ReadPyriteV1Feature(rdr io.Reader) (*PyriteV1, error) {
	f := &PyriteV1{}
	if err := binary.Read(rdr, binary.BigEndian, f); err != nil {
		return nil, err
	}
	return f, nil
}

func ReadPyriteV2Feature(rdr io.Reader) (*PyriteV2, error) {
	f := &PyriteV2{}
	if err := binary.Read(rdr, binary.BigEndian, f); err != nil {
		return nil, err
	}
	return f, nil
}

func ReadRubyV1Feature(rdr io.Reader) (*RubyV1, error) {
	f := &RubyV1{}
	if err := binary.Read(rdr, binary.BigEndian, f); err != nil {
		return nil, err
	}
	return f, nil
}

func ReadLockingLBAFeature(rdr io.Reader) (*LockingLBA, error) {
	f := &LockingLBA{}
	return f, nil
}

func ReadBlockSIDFeature(rdr io.Reader) (*BlockSID, error) {
	f := &BlockSID{}
	var raw uint8
	if err := binary.Read(rdr, binary.BigEndian, &raw); err != nil {
		return nil, err
	}
	f.SIDValueState = raw&0x1 > 0
	f.SIDAuthenticationBlockedState = raw&0x2 > 0
	f.LockingSPFreezeLockSupported = raw&0x4 > 0
	f.LockingSPFreezeLockState = raw&0x8 > 0
	if err := binary.Read(rdr, binary.BigEndian, &raw); err != nil {
		return nil, err
	}
	f.HardwareReset = raw&0x1 > 0
	return f, nil
}

func ReadNamespaceLockingFeature(rdr io.Reader) (*NamespaceLocking, error) {
	d := struct {
		Range                     uint8
		_                         [3]byte
		MaximumKeyCount           uint32
		UnusedKeyCount            uint32
		MaximumRangesPerNamespace uint32
	}{}
	if err := binary.Read(rdr, binary.BigEndian, &d); err != nil {
		return nil, err
	}

	return &NamespaceLocking{
		Range_C:                   d.Range&0x80 > 0,
		Range_P:                   d.Range&0x40 > 0,
		SUM_C:                     d.Range&0x20 > 0,
		MaximumKeyCount:           d.MaximumKeyCount,
		UnusedKeyCount:            d.UnusedKeyCount,
		MaximumRangesPerNamespace: d.MaximumRangesPerNamespace,
	}, nil
}

// ReadDataRemovalFeature decodes the feature dependent data of a Supported
// Data Removal Mechanism feature descriptor.
//
// Parameters:
//   - rdr: the descriptor from byte 4 on.
//
// Returns the decoded descriptor, or the error of the underlying read when
// rdr holds fewer than the 16 bytes that carry defined fields.
//
// Reserved bits are ignored, and the reserved bytes 20 to 35 are left
// unread for the caller to discard, like the other Read functions do.
//
// Ref: Pyrite SSC v2.01 §3.1.1.5, Table 7; Opal SSC v2.30 §3.1.1.6,
// Table 8.
func ReadDataRemovalFeature(rdr io.Reader) (*DataRemoval, error) {
	d := struct {
		_          uint8
		Processing uint8
		Supported  uint8
		TimeFormat uint8
		Times      [6]uint16
	}{}
	if err := binary.Read(rdr, binary.BigEndian, &d); err != nil {
		return nil, err
	}
	return &DataRemoval{
		OperationProcessing:  d.Processing&0x01 != 0,
		OperationInterrupted: d.Processing&0x02 != 0,
		SupportedMechanisms:  DataRemovalMechanism(d.Supported) & dataRemovalMechanismMask,
		TimeInMinutes:        DataRemovalMechanism(d.TimeFormat) & dataRemovalMechanismMask,
		Times:                d.Times,
	}, nil
}

func ReadNamespaceGeometryFeature(rdr io.Reader) (*NamespaceGeometry, error) {
	f := &NamespaceGeometry{}
	return f, nil
}

func ReadShadowMBRForMultipleNamespacesFeature(rdr io.Reader) (*ShadowMBRForMultipleNamespaces, error) {
	var raw uint8
	if err := binary.Read(rdr, binary.BigEndian, &raw); err != nil {
		return nil, err
	}

	return &ShadowMBRForMultipleNamespaces{
		ANS_C: raw&0x1 > 0,
	}, nil
}

func ReadSeagatePorts(rdr io.Reader) (*SeagatePorts, error) {
	f := &SeagatePorts{}
	for {
		p := SeagatePort{}
		d := struct {
			Ident int32
			State uint8
			_     [3]byte
		}{}
		if err := binary.Read(rdr, binary.BigEndian, &d); err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}

		p.PortIdentifier = d.Ident
		p.PortLocked = d.State
		f.Ports = append(f.Ports, p)
	}
	return f, nil
}
