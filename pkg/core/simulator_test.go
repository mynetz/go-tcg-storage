// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package core_test

import (
	"errors"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/internal/testhelper"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/method"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// value returns the value that p points to, or nil if p is nil, so that a
// failure message shows an optional property's value rather than its
// address.
func value[T any](p *T) any {
	if p == nil {
		return nil
	}
	return *p
}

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

// TestComIDManagementSimulator verifies and resets the base ComID of a
// simulated Pyrite SSC 2.01 drive. The drive has no dynamic ComIDs, so
// GetComID fails and FindComID falls back to the base ComID.
//
// Ref: Core Spec §3.3.4.7.4, §3.3.4.7.5; Pyrite SSC v2.01 §3.2.2,
// §3.3.3, Table 4.
func TestComIDManagementSimulator(t *testing.T) {
	c, err := core.NewCoreFromDrive(testhelper.Open(t))
	if err != nil {
		t.Fatalf("NewCoreFromDrive: %v", err)
	}
	if c.PyriteV2 == nil {
		t.Fatal("no Pyrite SSC V2.00 feature")
	}
	base := core.ComID(c.PyriteV2.BaseComID)
	if valid, err := core.IsComIDValid(c, base); err != nil || !valid {
		t.Errorf("IsComIDValid(0x%04x) = %t, %v, want true", base, valid, err)
	}
	if err := core.StackReset(c, base); err != nil {
		t.Errorf("StackReset(0x%04x) = %v", base, err)
	}
	if _, err := core.GetComID(c); err != drive.ErrNotSupported {
		t.Errorf("GetComID error = %v, want %v", err, drive.ErrNotSupported)
	}
	if comID, _, err := core.FindComID(c, c.Level0Discovery); err != nil || comID != base {
		t.Errorf("FindComID = 0x%04x, %v, want 0x%04x", comID, err, base)
	}
}

// TestControlSessionSimulator opens a control session on the ComID that
// FindComID selects on a simulated Pyrite SSC 2.01 drive: NewControlSession
// resets the stack of the ComID and exchanges the Properties. The drive
// reports the smallest buffer that Pyrite allows, at least as much for its
// responses and at least one session, and takes the host's buffer of
// 1 MiB as offered.
//
// Ref: Core Spec §5.2.2.1 to §5.2.2.4; Pyrite SSC v2.01 §4.1.1.1,
// Table 15.
func TestControlSessionSimulator(t *testing.T) {
	c, err := core.NewCoreFromDrive(testhelper.Open(t))
	if err != nil {
		t.Fatalf("NewCoreFromDrive: %v", err)
	}
	comID, _, err := core.FindComID(c, c.Level0Discovery)
	if err != nil {
		t.Fatalf("FindComID: %v", err)
	}
	cs, err := core.NewControlSession(c, c.Level0Discovery, core.WithComID(comID))
	if err != nil {
		t.Fatalf("NewControlSession: %v", err)
	}
	tp, hp := cs.TPerProperties, cs.HostProperties
	if tp.MaxComPacketSize != 2048 || tp.MaxPacketSize != 2028 || tp.MaxIndTokenSize != 1992 {
		t.Errorf("TPer buffer sizes = %d, %d, %d; want 2048, 2028, 1992", tp.MaxComPacketSize, tp.MaxPacketSize, tp.MaxIndTokenSize)
	}
	if tp.MaxResponseComPacketSize == nil || *tp.MaxResponseComPacketSize < 2048 {
		t.Errorf("TPer MaxResponseComPacketSize = %v, want at least 2048", value(tp.MaxResponseComPacketSize))
	}
	if tp.MaxSessions == nil || *tp.MaxSessions < 1 {
		t.Errorf("TPer MaxSessions = %v, want at least 1", value(tp.MaxSessions))
	}
	if hp.MaxComPacketSize != 1048576 || hp.MaxPacketSize != 1048556 || hp.MaxIndTokenSize != 1048520 {
		t.Errorf("host buffer sizes = %d, %d, %d; want 1048576, 1048556, 1048520", hp.MaxComPacketSize, hp.MaxPacketSize, hp.MaxIndTokenSize)
	}
}

// TestSessionSimulator opens a session to the Admin SP of a simulated
// Pyrite SSC 2.01 drive with NewSession and closes it with Close. The
// drive assigns a TSN outside the range reserved for special sessions. A
// session to the Locking SP, which is Manufactured-Inactive until
// Activate, fails with INVALID_PARAMETER.
//
// Ref: Core Spec §3.3.7.1.1, §3.3.7.1.5; §5.2.3.1, §5.2.3.2; Pyrite SSC
// v2.01 §5.2.2.1. TCG Storage Opal Family Test Cases v1.02, ETC-20.
func TestSessionSimulator(t *testing.T) {
	c, err := core.NewCoreFromDrive(testhelper.Open(t))
	if err != nil {
		t.Fatalf("NewCoreFromDrive: %v", err)
	}
	comID, _, err := core.FindComID(c, c.Level0Discovery)
	if err != nil {
		t.Fatalf("FindComID: %v", err)
	}
	cs, err := core.NewControlSession(c, c.Level0Discovery, core.WithComID(comID))
	if err != nil {
		t.Fatalf("NewControlSession: %v", err)
	}
	s, err := cs.NewSession(uid.AdminSP)
	if err != nil {
		t.Fatalf("NewSession(AdminSP): %v", err)
	}
	if s.TSN < 4096 {
		t.Errorf("TSN = %d, want at least 4096", s.TSN)
	}
	if err := s.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if _, err := cs.NewSession(uid.LockingSP); !errors.Is(err, method.ErrMethodStatusInvalidParameter) {
		t.Errorf("NewSession(LockingSP) error = %v, want %v", err, method.ErrMethodStatusInvalidParameter)
	}
}
