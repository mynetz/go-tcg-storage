// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package schema

// The columns of the LockingInfo table, which describes the locking
// capabilities of the TPer: those of Core Spec Table 225, and the
// alignment columns that Pyrite and Opal add.
//
// Ref: Core Spec §5.7.2.1, Table 225; Pyrite SSC v2.01 §4.3.5.1, Table 40.
const (
	LockingInfoUID                  = 0x00
	LockingInfoName                 = 0x01
	LockingInfoVersion              = 0x02
	LockingInfoEncryptSupport       = 0x03
	LockingInfoMaxRanges            = 0x04
	LockingInfoMaxReEncryptions     = 0x05
	LockingInfoKeysAvailableCfg     = 0x06
	LockingInfoAlignmentRequired    = 0x07
	LockingInfoLogicalBlockSize     = 0x08
	LockingInfoAlignmentGranularity = 0x09
	LockingInfoLowestAlignedLBA     = 0x0A
)

// The columns of the Locking table, whose objects are the locking ranges.
//
// Ref: Core Spec §5.7.2.2, Table 226.
const (
	LockingUID              = 0x00
	LockingName             = 0x01
	LockingCommonName       = 0x02
	LockingRangeStart       = 0x03
	LockingRangeLength      = 0x04
	LockingReadLockEnabled  = 0x05
	LockingWriteLockEnabled = 0x06
	LockingReadLocked       = 0x07
	LockingWriteLocked      = 0x08
	LockingLockOnReset      = 0x09
	LockingActiveKey        = 0x0A
	LockingNextKey          = 0x0B
	LockingReEncryptState   = 0x0C
	LockingReEncryptRequest = 0x0D
	LockingAdvKeyMode       = 0x0E
	LockingVerifyMode       = 0x0F
	LockingContOnReset      = 0x10
	LockingLastReEncryptLBA = 0x11
	LockingLastReEncStat    = 0x12
	LockingGeneralStatus    = 0x13
)
