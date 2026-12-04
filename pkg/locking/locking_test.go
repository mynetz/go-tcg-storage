// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package locking

import (
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/feature"
)

// TestSupportsMBRShadowing reads MBR shadowing support from Level 0
// Discovery: a drive supports it only if its Locking descriptor does not
// report it as not supported.
//
// Ref: Pyrite SSC v2.01 §2.9; §3.1.1.3, Table 5.
func TestSupportsMBRShadowing(t *testing.T) {
	tests := []struct {
		name string
		d0   *core.Level0Discovery
		want bool
	}{
		{"no Level 0 Discovery", nil, false},
		{"no Locking descriptor", &core.Level0Discovery{}, false},
		{"MBR shadowing not supported", &core.Level0Discovery{Locking: &feature.Locking{LockingSupported: true}}, false},
		{"MBR shadowing", &core.Level0Discovery{Locking: &feature.Locking{LockingSupported: true, MBRShadowing: true}}, true},
	}
	for _, tc := range tests {
		if got := SupportsMBRShadowing(tc.d0); got != tc.want {
			t.Errorf("%s: SupportsMBRShadowing = %t, want %t", tc.name, got, tc.want)
		}
	}
}
