// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package schema

import (
	"fmt"
	"testing"
)

// TestString names the values of the enumerated types as the
// specifications do, and other values by their type and number.
//
// Ref: Core Spec Tables 56, 61, 82, 89, 103, 128, 138 and 179; Pyrite SSC
// v2.01 Tables 14, 29 and 44.
func TestString(t *testing.T) {
	tests := []struct {
		v    fmt.Stringer
		want string
	}{
		{LifeCycleStateIssued, "Issued"},
		{LifeCycleStateIssuedDisabledFrozen, "Issued-Disabled-Frozen"},
		{LifeCycleState(7), "Unassigned"},
		{LifeCycleStateManufacturedInactive, "Manufactured-Inactive"},
		{LifeCycleStateManufactured, "Manufactured"},
		{LifeCycleStateManufacturedFailed, "Manufactured-Failed"},
		{LifeCycleState(14), "Unassigned"},
		{LifeCycleState(16), "LifeCycleState(16)"},
		{LifeCycleState(-1), "LifeCycleState(-1)"},
		{KindObject, "Object"},
		{KindByte, "Byte"},
		{Kind(0), "Kind(0)"},
		{Kind(3), "Kind(3)"},
		{AuthMethodNone, "None"},
		{AuthMethodPassword, "Password"},
		{AuthMethodTPerExchange, "TPerExchange"},
		{AuthMethod(8), "AuthMethod(8)"},
		{BooleanACEAnd, "And"},
		{BooleanACEOr, "Or"},
		{BooleanACENot, "Not"},
		{BooleanACE(3), "BooleanACE(3)"},
		{MessagingTypeNone, "None"},
		{MessagingType(129), "MessagingType(129)"},
		{HashProtocolNone, "None"},
		{HashProtocolSHA512, "SHA 512"},
		{HashProtocol(5), "HashProtocol(5)"},
		{DataRemovalMechanismOverwriteDataErase, "Overwrite Data Erase"},
		{DataRemovalMechanismVendorSpecificErase, "Vendor Specific Erase"},
		{DataRemovalMechanism(6), "DataRemovalMechanism(6)"},
		{ResetTypePowerCycle, "Power Cycle"},
		{ResetTypeProgrammatic, "Programmatic"},
		{ResetType(4), "ResetType(4)"},
		{ResetType(16), "Vendor Unique(16)"},
		{ResetType(32), "ResetType(32)"},
		{EncryptSupportNone, "None"},
		{EncryptSupportMediaEncryption, "Media Encryption"},
		{EncryptSupport(2), "EncryptSupport(2)"},
	}
	for _, tc := range tests {
		if got := tc.v.String(); got != tc.want {
			t.Errorf("%T(%d).String() = %q, want %q", tc.v, tc.v, got, tc.want)
		}
	}
}
