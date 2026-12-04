// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package schema

import "fmt"

// enumName returns the name of a value of an enumerated type.
//
// Parameters:
//   - names: the names of the values, indexed by value; "" for a value
//     without a name.
//   - typ: the name of the Go type.
//   - v: the value.
//
// Returns the value's name, or the type's name and the value in decimal,
// such as "Kind(7)", for a value without one.
func enumName[T ~int | ~uint](names []string, typ string, v T) string {
	if v >= 0 && uint64(v) < uint64(len(names)) && names[v] != "" {
		return names[v]
	}
	return fmt.Sprintf("%s(%d)", typ, v)
}

// LifeCycleState is a value of the life_cycle_state type: the state of an
// SP in its life cycle, as the LifeCycleState column of the Admin SP's SP
// table records it.
//
// The type is signed, as pkg/core/table has always declared it, so that
// -1 can stand for a state that is not known.
//
// Ref: Core Spec §5.1.3.46, Tables 102 and 103; Pyrite SSC v2.01 §5.2.3,
// Table 44.
type LifeCycleState int

const (
	LifeCycleStateIssued                     LifeCycleState = 0  // Ref: Core Spec §5.1.3.46, Table 103 "Issued"
	LifeCycleStateIssuedDisabled             LifeCycleState = 1  // Ref: Core Spec §5.1.3.46, Table 103 "Issued-Disabled"
	LifeCycleStateIssuedFrozen               LifeCycleState = 2  // Ref: Core Spec §5.1.3.46, Table 103 "Issued-Frozen"
	LifeCycleStateIssuedDisabledFrozen       LifeCycleState = 3  // Ref: Core Spec §5.1.3.46, Table 103 "Issued-Disabled-Frozen"
	LifeCycleStateIssuedFailed               LifeCycleState = 4  // Ref: Core Spec §5.1.3.46, Table 103 "Issued-Failed"
	LifeCycleStateManufacturedInactive       LifeCycleState = 8  // Ref: Pyrite SSC v2.01 §5.2.3, Table 44 "manufactured-inactive"
	LifeCycleStateManufactured               LifeCycleState = 9  // Ref: Pyrite SSC v2.01 §5.2.3, Table 44 "manufactured"
	LifeCycleStateManufacturedDisabled       LifeCycleState = 10 // Ref: Pyrite SSC v2.01 §5.2.3, Table 44 "manufactured-disabled"
	LifeCycleStateManufacturedFrozen         LifeCycleState = 11 // Ref: Pyrite SSC v2.01 §5.2.3, Table 44 "manufactured-frozen"
	LifeCycleStateManufacturedDisabledFrozen LifeCycleState = 12 // Ref: Pyrite SSC v2.01 §5.2.3, Table 44 "manufactured-disabled-frozen"
	LifeCycleStateManufacturedFailed         LifeCycleState = 13 // Ref: Pyrite SSC v2.01 §5.2.3, Table 44 "manufactured-failed"
)

// lifeCycleStateNames holds the names of the life cycle states, indexed
// by value: those of Core Spec Table 103 and, for the states that it
// reserves for SSCs, those of Pyrite SSC v2.01 Table 44.
var lifeCycleStateNames = []string{
	"Issued", "Issued-Disabled", "Issued-Frozen", "Issued-Disabled-Frozen", "Issued-Failed",
	"Unassigned", "Unassigned", "Unassigned",
	"Manufactured-Inactive", "Manufactured", "Manufactured-Disabled", "Manufactured-Frozen",
	"Manufactured-Disabled-Frozen", "Manufactured-Failed",
	"Unassigned", "Unassigned",
}

// String returns the name of the life cycle state.
//
// Returns the name that the specifications give the state, "Unassigned"
// for the values they leave unassigned, or "LifeCycleState(n)" for a
// value n outside the enumeration, such as -1.
func (l LifeCycleState) String() string {
	return enumName(lifeCycleStateNames, "LifeCycleState", l)
}

// Kind is a value of the table_kind type: the kind of a table, as the
// Kind column of the Table table records it.
//
// Ref: Core Spec §3.2.5.1; §5.1.3.74, Tables 137 and 138.
type Kind uint

const (
	KindObject Kind = 1 // Ref: Core Spec §5.1.3.74, Table 138 "Object"
	KindByte   Kind = 2 // Ref: Core Spec §5.1.3.74, Table 138 "Byte"
)

// String returns "Object", "Byte", or "Kind(n)" for any other value n.
func (k Kind) String() string {
	return enumName([]string{KindObject: "Object", KindByte: "Byte"}, "Kind", k)
}

// AuthMethod is a value of the auth_method type: how an authority is
// authenticated, as the Operation column of the Authority table records
// it.
//
// Ref: Core Spec §5.1.3.8, Tables 55 and 56; §5.3.4.1.3.
type AuthMethod uint

const (
	AuthMethodNone         AuthMethod = 0 // Ref: Core Spec §5.1.3.8, Table 56 "None"
	AuthMethodPassword     AuthMethod = 1 // Ref: Core Spec §5.1.3.8, Table 56 "Password"
	AuthMethodExchange     AuthMethod = 2 // Ref: Core Spec §5.1.3.8, Table 56 "Exchange"
	AuthMethodSign         AuthMethod = 3 // Ref: Core Spec §5.1.3.8, Table 56 "Sign"
	AuthMethodSymK         AuthMethod = 4 // Ref: Core Spec §5.1.3.8, Table 56 "SymK"
	AuthMethodHMAC         AuthMethod = 5 // Ref: Core Spec §5.1.3.8, Table 56 "HMAC"
	AuthMethodTPerSign     AuthMethod = 6 // Ref: Core Spec §5.1.3.8, Table 56 "TPerSign"
	AuthMethodTPerExchange AuthMethod = 7 // Ref: Core Spec §5.1.3.8, Table 56 "TPerExchange"
)

// String returns the name that Core Spec Table 56 gives the method, or
// "AuthMethod(n)" for a reserved value n.
func (m AuthMethod) String() string {
	names := []string{"None", "Password", "Exchange", "Sign", "SymK", "HMAC", "TPerSign", "TPerExchange"}
	return enumName(names, "AuthMethod", m)
}

// BooleanACE is a value of the boolean_ACE type: an operator of the
// postfix Boolean expression of authorities in the BooleanExpr column of
// an ACE.
//
// Ref: Core Spec §5.1.3.11, Tables 60 and 61; §5.3.4.3.2.
type BooleanACE uint

const (
	BooleanACEAnd BooleanACE = 0 // Ref: Core Spec §5.1.3.11, Table 61 "And"
	BooleanACEOr  BooleanACE = 1 // Ref: Core Spec §5.1.3.11, Table 61 "Or"
	BooleanACENot BooleanACE = 2 // Ref: Core Spec §5.1.3.11, Table 61 "Not"
)

// String returns "And", "Or", "Not", or "BooleanACE(n)" for any other
// value n.
func (b BooleanACE) String() string {
	return enumName([]string{"And", "Or", "Not"}, "BooleanACE", b)
}

// MessagingType is a value of the messaging_type type: the secure
// messaging that an authority requires, as the Secure column of the
// Authority table records it.
//
// Only None, which authorities without secure messaging have, is named
// here; Core Spec Table 179 lists the algorithms of the other values.
//
// Ref: Core Spec §5.1.3.55, Table 113; §5.3.2.10, Table 179.
type MessagingType uint

// MessagingTypeNone is the messaging type of an authority that requires
// no secure messaging.
const MessagingTypeNone MessagingType = 0 // Ref: Core Spec §5.3.2.10, Table 179 "None"

// String returns "None", or "MessagingType(n)" for any other value n.
func (m MessagingType) String() string {
	return enumName([]string{"None"}, "MessagingType", m)
}

// HashProtocol is a value of the hash_protocol type: the hash algorithm
// with which an authority signs, as the HashAndSign column of the
// Authority table records it.
//
// Ref: Core Spec §5.1.3.35, Tables 88 and 89.
type HashProtocol uint

const (
	HashProtocolNone   HashProtocol = 0 // Ref: Core Spec §5.1.3.35, Table 89 "None"
	HashProtocolSHA1   HashProtocol = 1 // Ref: Core Spec §5.1.3.35, Table 89 "SHA 1"
	HashProtocolSHA256 HashProtocol = 2 // Ref: Core Spec §5.1.3.35, Table 89 "SHA 256"
	HashProtocolSHA384 HashProtocol = 3 // Ref: Core Spec §5.1.3.35, Table 89 "SHA 384"
	HashProtocolSHA512 HashProtocol = 4 // Ref: Core Spec §5.1.3.35, Table 89 "SHA 512"
)

// String returns the name that Core Spec Table 89 gives the algorithm, or
// "HashProtocol(n)" for a reserved value n.
func (h HashProtocol) String() string {
	return enumName([]string{"None", "SHA 1", "SHA 256", "SHA 384", "SHA 512"}, "HashProtocol", h)
}

// DataRemovalMechanism is a value of the data_removal_mechanism type: the
// mechanism with which the TPer removes user data on Revert and RevertSP,
// as the ActiveDataRemovalMechanism column of the DataRemovalMechanism
// table records it.
//
// Value n stands for the mechanism of bit n of the Supported Data Removal
// Mechanism field of Level 0 Discovery, which feature.DataRemovalMechanism
// holds.
//
// Ref: Pyrite SSC v2.01 §4.2.5.1, Tables 28 and 29; §3.1.1.5.2, Table 8.
type DataRemovalMechanism uint

const (
	DataRemovalMechanismOverwriteDataErase  DataRemovalMechanism = 0 // Ref: Pyrite SSC v2.01 §4.2.5.1, Table 29 "Overwrite Data Erase"
	DataRemovalMechanismBlockErase          DataRemovalMechanism = 1 // Ref: Pyrite SSC v2.01 §4.2.5.1, Table 29 "Block Erase"
	DataRemovalMechanismCryptoErase         DataRemovalMechanism = 2 // Ref: Pyrite SSC v2.01 §4.2.5.1, Table 29 "Crypto Erase"
	DataRemovalMechanismUnmap               DataRemovalMechanism = 3 // Ref: Pyrite SSC v2.01 §4.2.5.1, Table 29 "Unmap"
	DataRemovalMechanismResetWritePointers  DataRemovalMechanism = 4 // Ref: Pyrite SSC v2.01 §4.2.5.1, Table 29 "Reset Write Pointers"
	DataRemovalMechanismVendorSpecificErase DataRemovalMechanism = 5 // Ref: Pyrite SSC v2.01 §4.2.5.1, Table 29 "Vendor Specific Erase"
)

// String returns the name that Pyrite SSC v2.01 Table 29 gives the
// mechanism, or "DataRemovalMechanism(n)" for a reserved value n.
func (d DataRemovalMechanism) String() string {
	names := []string{"Overwrite Data Erase", "Block Erase", "Crypto Erase", "Unmap",
		"Reset Write Pointers", "Vendor Specific Erase"}
	return enumName(names, "DataRemovalMechanism", d)
}

// ResetType is an element of the reset_types type, a set of TCG resets:
// one kind of reset. The LockOnReset column of the Locking table, for
// example, holds the resets that lock a range.
//
// Ref: Core Spec §5.1.3.67, Tables 127 and 128; Pyrite SSC v2.01 §3.3.5.2,
// Table 14.
type ResetType uint

const (
	ResetTypePowerCycle   ResetType = 0 // Ref: Core Spec §5.1.3.67, Table 128 "Power Cycle"
	ResetTypeHardware     ResetType = 1 // Ref: Core Spec §5.1.3.67, Table 128 "Hardware"
	ResetTypeHotPlug      ResetType = 2 // Ref: Core Spec §5.1.3.67, Table 128 "HotPlug"
	ResetTypeProgrammatic ResetType = 3 // Ref: Pyrite SSC v2.01 §3.3.5.2, Table 14 "Programmatic"
)

// String returns the name of the reset, "Vendor Unique(n)" for a value n
// that the specifications leave to the vendor, or "ResetType(n)" for a
// reserved value n.
func (r ResetType) String() string {
	if r >= 16 && r <= 31 {
		return enumName(nil, "Vendor Unique", r)
	}
	return enumName([]string{"Power Cycle", "Hardware", "HotPlug", "Programmatic"}, "ResetType", r)
}

// EncryptSupport is a value of the enc_supported type: whether the TPer
// encrypts user data, as the EncryptSupport column of the LockingInfo
// table records it.
//
// Ref: Core Spec §5.1.3.30, Tables 81 and 82.
type EncryptSupport uint

const (
	EncryptSupportNone            EncryptSupport = 0 // Ref: Core Spec §5.1.3.30, Table 82 "None"
	EncryptSupportMediaEncryption EncryptSupport = 1 // Ref: Core Spec §5.1.3.30, Table 82 "Media Encryption"
)

// String returns "None", "Media Encryption", or "EncryptSupport(n)" for a
// reserved value n.
func (e EncryptSupport) String() string {
	return enumName([]string{"None", "Media Encryption"}, "EncryptSupport", e)
}
