// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package uid

import "testing"

// TestObjectsOfTables checks objects against the tables that hold them: a
// table's UID ends in four zero bytes, and its objects' UIDs begin with
// the first four bytes of the table's UID.
//
// Ref: Core Spec §3.2.5.3.
func TestObjectsOfTables(t *testing.T) {
	tests := []struct {
		name  string
		obj   RowUID
		table TableUID
	}{
		{"SPInfoObj", Base_SPInfoObj, Base_SPInfoTable},
		{"C_PIN_SID", Admin_C_PIN_SIDRow, Admin_C_PINTable},
		{"C_PIN_MSID", Admin_C_PIN_MSIDRow, Admin_C_PINTable},
		{"TPerInfoObj", Admin_TPerInfoObj, Admin_TPerInfoTable},
		{"Template Base", Admin_TemplateBaseObj, Admin_TemplateTable},
		{"Template Admin", Admin_TemplateAdminObj, Admin_TemplateTable},
		{"Template Locking", Admin_TemplateLockingObj, Admin_TemplateTable},
		{"Admin SP", RowUID(AdminSP), Admin_SPTable},
		{"Locking SP", RowUID(LockingSP), Admin_SPTable},
		{"DataRemovalMechanismObj", Admin_DataRemovalMechanismObj, Admin_DataRemovalMechanismTable},
		{"ACE_Anybody", ACE_Anybody, Base_ACETable},
		{"ACE_C_PIN_SID_Get_NOPIN", ACE_C_PIN_SID_Get_NOPIN, Base_ACETable},
		{"ACE_C_PIN_SID_Set_PIN", ACE_C_PIN_SID_Set_PIN, Base_ACETable},
		{"ACE_C_PIN_MSID_Get_PIN", ACE_C_PIN_MSID_Get_PIN, Base_ACETable},
		{"ACE_TPerInfo_Set_ProgrammaticResetEnable", ACE_TPerInfo_Set_ProgrammaticResetEnable, Base_ACETable},
		{"ACE_DataRemovalMechanism_Set_ActiveDataRemovalMechanism", ACE_DataRemovalMechanism_Set_ActiveDataRemovalMechanism, Base_ACETable},
		{"ACE_SP_SID", ACE_SP_SID, Base_ACETable},
		{"ACE_Admin", ACE_Admin, Base_ACETable},
		{"ACE_ACE_Get_All", ACE_ACE_Get_All, Base_ACETable},
		{"ACE_ACE_Set_BooleanExpression", ACE_ACE_Set_BooleanExpression, Base_ACETable},
		{"ACE_Authority_Get_All", ACE_Authority_Get_All, Base_ACETable},
		{"ACE_Authority_Set_Enabled", ACE_Authority_Set_Enabled, Base_ACETable},
		{"ACE_C_PIN_Admins_Get_All_NOPIN", ACE_C_PIN_Admins_Get_All_NOPIN, Base_ACETable},
		{"ACE_C_PIN_Admins_Set_PIN", ACE_C_PIN_Admins_Set_PIN, Base_ACETable},
		{"ACE_C_PIN_User1_Set_PIN", ACE_C_PIN_User1_Set_PIN, Base_ACETable},
		{"ACE_C_PIN_User2_Set_PIN", ACE_C_PIN_User2_Set_PIN, Base_ACETable},
		{"ACE_Locking_GlobalRange_Get_RangeStartToActiveKey", ACE_Locking_GlobalRange_Get_RangeStartToActiveKey, Base_ACETable},
		{"ACE_Locking_GlobalRange_Set_RdLocked", ACE_Locking_GlobalRange_Set_RdLocked, Base_ACETable},
		{"ACE_Locking_GlobalRange_Set_WrLocked", ACE_Locking_GlobalRange_Set_WrLocked, Base_ACETable},
		{"ACE_Locking_GlblRng_Admins_Set", ACE_Locking_GlblRng_Admins_Set, Base_ACETable},
		{"ACE_DataStore_Get_All", ACE_DataStore_Get_All, Base_ACETable},
		{"ACE_DataStore_Set_All", ACE_DataStore_Set_All, Base_ACETable},
		{"Users", RowUID(LockingAuthorityUsers), AuthorityTable},
		{"User1", RowUID(LockingAuthorityUser1), AuthorityTable},
		{"User2", RowUID(LockingAuthorityUser2), AuthorityTable},
		{"C_PIN_Admin1", Locking_C_PIN_Admin1Row, Admin_C_PINTable},
		{"C_PIN_User1", Locking_C_PIN_User1Row, Admin_C_PINTable},
		{"C_PIN_User2", Locking_C_PIN_User2Row, Admin_C_PINTable},
		{"LockingInfoObj", LockingInfoObj, Locking_LockingInfoTable},
		{"Global Range", GlobalRangeRowUID, Locking_LockingTable},
		{"Anybody", RowUID(AuthorityAnybody), AuthorityTable},
		{"Admins", RowUID(AuthorityAdmins), AuthorityTable},
		{"SID", RowUID(AuthoritySID), AuthorityTable},
	}
	for _, tc := range tests {
		if [4]byte(tc.table[4:]) != [4]byte{} {
			t.Errorf("%s: table UID % x does not end in four zero bytes", tc.name, tc.table)
		}
		if [4]byte(tc.obj[:4]) != [4]byte(tc.table[:4]) {
			t.Errorf("%s: UID % x is not an object of table % x", tc.name, tc.obj, tc.table)
		}
	}
}

// TestHalfUID checks the names that encode the options of values of
// Alternative types, such as those of ACE_expression.
//
// Ref: Core Spec §5.1.2 item c; §5.3.4.3.2, Table 210.
func TestHalfUID(t *testing.T) {
	tests := []struct {
		name string
		typ  TypeUID
		want [4]byte
	}{
		{"Authority_object_ref", TypeAuthorityObjectRef, [4]byte{0x00, 0x00, 0x0C, 0x05}},
		{"boolean_ACE", TypeBooleanACE, [4]byte{0x00, 0x00, 0x04, 0x0E}},
		{"object_ref", TypeObjectRef, [4]byte{0x00, 0x00, 0x0F, 0x02}},
		{"table_ref", TypeTableRef, [4]byte{0x00, 0x00, 0x0F, 0x03}},
	}
	for _, tc := range tests {
		if got := tc.typ.HalfUID(); got != tc.want {
			t.Errorf("%s: HalfUID() = % x, want % x", tc.name, got, tc.want)
		}
	}
}
