// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package core_test

import (
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/internal/testhelper"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core"
)

// TestDiscovery0Simulator runs Level 0 Discovery against a simulated
// Pyrite SSC 2.01 drive and checks for the feature descriptors that SSC
// requires.
//
// Ref: Pyrite SSC v2.01 §3.1.1.
func TestDiscovery0Simulator(t *testing.T) {
	c, err := core.NewCoreFromDrive(testhelper.Open(t))
	if err != nil {
		t.Fatalf("NewCoreFromDrive: %v", err)
	}
	if c.TPer == nil || !c.TPer.SyncSupported {
		t.Errorf("TPer = %+v, want a TPer feature with synchronous protocol support", c.TPer)
	}
	if c.Locking == nil || !c.Locking.LockingSupported {
		t.Errorf("Locking = %+v, want a Locking feature with locking support", c.Locking)
	}
	if c.PyriteV2 == nil || c.PyriteV2.NumComID == 0 {
		t.Errorf("PyriteV2 = %+v, want a Pyrite SSC V2.00 feature with at least one ComID", c.PyriteV2)
	}
	if c.DataRemoval == nil || c.DataRemoval.SupportedMechanisms == 0 {
		t.Errorf("DataRemoval = %+v, want a Supported Data Removal Mechanism feature", c.DataRemoval)
	}
}
