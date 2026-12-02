// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package testhelper opens simulated drives for the tests of this module.
//
// Tests use a simulated drive where they would otherwise need a real one,
// the way go-tpm's tests open the TPM simulator of go-tpm-tools. The
// simulator, github.com/mynetz/tcg-storage-simulator, is a separate module
// that itself builds on this one. To keep that relation free of import
// cycles, this package is the only one in the module that imports the
// simulator, and only tests import this package.
package testhelper

import (
	"errors"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/simulator"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// Open returns a simulated drive that runs in the test process, and closes
// it when the test ends.
//
// Parameters:
//   - tb: the test or benchmark that uses the drive.
//
// Returns the drive. Open fails tb if the simulator cannot be created, and
// reports a failure if closing the drive fails, unless the test closed it
// already.
func Open(tb testing.TB) drive.DriveIntf {
	tb.Helper()
	sim, err := simulator.New()
	if err != nil {
		tb.Fatalf("simulator.New: %v", err)
	}
	tb.Cleanup(func() {
		if err := sim.Close(); err != nil && !errors.Is(err, simulator.ErrClosed) {
			tb.Errorf("closing the simulated drive: %v", err)
		}
	})
	return sim
}
