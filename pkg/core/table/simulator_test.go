// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package table_test

import (
	"errors"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/internal/testhelper"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/method"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/table"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// controlSession opens a control session on the ComID that FindComID
// selects on a simulated Pyrite SSC 2.01 drive.
func controlSession(t *testing.T) *core.ControlSession {
	t.Helper()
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
	return cs
}

// TestAdminSPSimulator takes ownership of a simulated Pyrite SSC 2.01
// drive with the table API: a session as Anybody reads the MSID, TPerInfo
// and the life cycle of the Locking SP, authenticates SID with the MSID,
// reads C_PIN_SID without its PIN, and sets SID's PIN. A session as SID
// then opens with the new PIN but not with the MSID.
//
// Ref: Core Spec §5.2.3.1; §5.3.3.6, §5.3.3.7, §5.3.3.12; Pyrite SSC v2.01
// §4.2. TCG Storage Opal Family Test Cases v1.02, UCT-03, SPF-13.
func TestAdminSPSimulator(t *testing.T) {
	cs := controlSession(t)
	s, err := cs.NewSession(uid.AdminSP)
	if err != nil {
		t.Fatalf("NewSession(AdminSP): %v", err)
	}
	msid, err := table.Admin_C_PIN_MSID_GetPIN(s)
	if err != nil || len(msid) == 0 {
		t.Fatalf("Admin_C_PIN_MSID_GetPIN = %q, %v; want the MSID", msid, err)
	}
	info, err := table.Admin_TPerInfo(s)
	if err != nil {
		t.Fatalf("Admin_TPerInfo: %v", err)
	}
	if row := info[uid.Admin_TPerInfoObj]; len(row.SSC) != 1 || row.SSC[0] != "Pyrite" ||
		row.ProgrammaticResetEnable == nil || *row.ProgrammaticResetEnable {
		t.Errorf("Admin_TPerInfo = %+v, want SSC Pyrite and ProgrammaticResetEnable false", row)
	}
	if lcs, err := table.Admin_SP_GetLifeCycleState(s, uid.LockingSP); err != nil || lcs != table.ManufacturedInactive {
		t.Errorf("Admin_SP_GetLifeCycleState(LockingSP) = %v, %v; want %v", lcs, err, table.ManufacturedInactive)
	}
	if err := table.ThisSP_Authenticate(s, uid.AuthoritySID, []byte("not the MSID")); !errors.Is(err, table.ErrAuthenticationFailed) {
		t.Errorf("ThisSP_Authenticate(SID) with a wrong password = %v, want %v", err, table.ErrAuthenticationFailed)
	}
	if err := table.ThisSP_Authenticate(s, uid.AuthoritySID, msid); err != nil {
		t.Fatalf("ThisSP_Authenticate(SID) with the MSID: %v", err)
	}
	pin, err := table.CPINInfo(s)
	if err != nil || pin.UID != uid.Admin_C_PIN_SIDRow || pin.PIN != nil {
		t.Errorf("CPINInfo = %+v, %v; want C_PIN_SID without its PIN", pin, err)
	}
	owner := []byte("0123456789abcdef0123456789abcdef")
	if err := table.Admin_C_Pin_SID_SetPIN(s, owner); err != nil {
		t.Fatalf("Admin_C_Pin_SID_SetPIN: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := cs.NewSession(uid.AdminSP, core.WithAuthority(uid.AuthoritySID), core.WithPassword(msid)); !errors.Is(err, method.ErrMethodStatusNotAuthorized) {
		t.Errorf("NewSession(AdminSP) as SID with the MSID error = %v, want %v", err, method.ErrMethodStatusNotAuthorized)
	}
	s, err = cs.NewSession(uid.AdminSP, core.WithAuthority(uid.AuthoritySID), core.WithPassword(owner))
	if err != nil {
		t.Fatalf("NewSession(AdminSP) as SID with the new PIN: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}
