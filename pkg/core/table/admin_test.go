// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package table

import "testing"

// TestLifeCycleStateString names life cycle states as the specifications
// do, and values outside the enumeration by their number.
//
// Ref: Core Spec §5.1.3.46, Table 103; Pyrite SSC v2.01 §5.2.3, Table 44.
func TestLifeCycleStateString(t *testing.T) {
	tests := map[LifeCycleState]string{
		Issued:                     "Issued",
		IssuedDisabledFrozen:       "Issued-Disabled-Frozen",
		5:                          "Unassigned",
		ManufacturedInactive:       "Manufactured-Inactive",
		Manufactured:               "Manufactured",
		ManufacturedDisabledFrozen: "Manufactured-Disabled-Frozen",
		ManufacturedFailed:         "Manufactured-Failed",
		15:                         "Unassigned",
		16:                         "LifeCycleState(16)",
		-1:                         "LifeCycleState(-1)",
	}
	for l, want := range tests {
		if got := l.String(); got != want {
			t.Errorf("LifeCycleState(%d).String() = %q, want %q", int(l), got, want)
		}
	}
}
