// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package uid

// The ACEs of the Admin SP that Pyrite requires of every TPer, named as
// its ACE table names them. They are objects of the ACE table, which the
// ACLs of the AccessControl table refer to.
//
// Ref: Core Spec §5.3.2.9; Pyrite SSC v2.01 §4.2.1.6, Table 21.
var (
	ACE_Anybody                                             = Base_ACETable.Row([4]byte{0x00, 0x00, 0x00, 0x01}) // Ref: Pyrite SSC v2.01 §4.2.1.6, Table 21 "ACE_Anybody"
	ACE_C_PIN_SID_Get_NOPIN                                 = Base_ACETable.Row([4]byte{0x00, 0x00, 0x8C, 0x02}) // Ref: Pyrite SSC v2.01 §4.2.1.6, Table 21 "ACE_C_PIN_SID_Get_NOPIN"
	ACE_C_PIN_SID_Set_PIN                                   = Base_ACETable.Row([4]byte{0x00, 0x00, 0x8C, 0x03}) // Ref: Pyrite SSC v2.01 §4.2.1.6, Table 21 "ACE_C_PIN_SID_Set_PIN"
	ACE_C_PIN_MSID_Get_PIN                                  = Base_ACETable.Row([4]byte{0x00, 0x00, 0x8C, 0x04}) // Ref: Pyrite SSC v2.01 §4.2.1.6, Table 21 "ACE_C_PIN_MSID_Get_PIN"
	ACE_TPerInfo_Set_ProgrammaticResetEnable                = Base_ACETable.Row([4]byte{0x00, 0x03, 0x00, 0x03}) // Ref: Pyrite SSC v2.01 §4.2.1.6, Table 21 "ACE_TPerInfo_Set_ProgrammaticResetEnable"
	ACE_SP_SID                                              = Base_ACETable.Row([4]byte{0x00, 0x03, 0x00, 0x02}) // Ref: Pyrite SSC v2.01 §4.2.1.6, Table 21 "ACE_SP_SID"
	ACE_DataRemovalMechanism_Set_ActiveDataRemovalMechanism = Base_ACETable.Row([4]byte{0x00, 0x05, 0x00, 0x01}) // Ref: Pyrite SSC v2.01 §4.2.1.6, Table 21 "ACE_DataRemovalMechanism_Set_ActiveDataRemovalMechanism"
)

// The ACEs of the Locking SP that Pyrite requires of every TPer, besides
// ACE_Anybody, named as its ACE table names them; those of the shadow MBR,
// which Pyrite makes optional, are left out. ACE_Admin and
// ACE_C_PIN_Admins_Set_PIN are also optional ACEs of the Admin SP.
//
// Ref: Core Spec §5.3.2.9; Pyrite SSC v2.01 §4.3.1.7, Table 37.
var (
	ACE_Admin                                         = Base_ACETable.Row([4]byte{0x00, 0x00, 0x00, 0x02}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_Admin"
	ACE_ACE_Get_All                                   = Base_ACETable.Row([4]byte{0x00, 0x03, 0x80, 0x00}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_ACE_Get_All"
	ACE_ACE_Set_BooleanExpression                     = Base_ACETable.Row([4]byte{0x00, 0x03, 0x80, 0x01}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_ACE_Set_BooleanExpression"
	ACE_Authority_Get_All                             = Base_ACETable.Row([4]byte{0x00, 0x03, 0x90, 0x00}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_Authority_Get_All"
	ACE_Authority_Set_Enabled                         = Base_ACETable.Row([4]byte{0x00, 0x03, 0x90, 0x01}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_Authority_Set_Enabled"
	ACE_C_PIN_Admins_Get_All_NOPIN                    = Base_ACETable.Row([4]byte{0x00, 0x03, 0xA0, 0x00}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_C_PIN_Admins_Get_All_NOPIN"
	ACE_C_PIN_Admins_Set_PIN                          = Base_ACETable.Row([4]byte{0x00, 0x03, 0xA0, 0x01}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_C_PIN_Admins_Set_PIN"
	ACE_C_PIN_User1_Set_PIN                           = Base_ACETable.Row([4]byte{0x00, 0x03, 0xA8, 0x01}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_C_PIN_User1_Set_PIN"
	ACE_C_PIN_User2_Set_PIN                           = Base_ACETable.Row([4]byte{0x00, 0x03, 0xA8, 0x02}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_C_PIN_User2_Set_PIN"
	ACE_Locking_GlobalRange_Get_RangeStartToActiveKey = Base_ACETable.Row([4]byte{0x00, 0x03, 0xD0, 0x00}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_Locking_GlobalRange_Get_RangeStartToActiveKey"
	ACE_Locking_GlobalRange_Set_RdLocked              = Base_ACETable.Row([4]byte{0x00, 0x03, 0xE0, 0x00}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_Locking_GlobalRange_Set_RdLocked"
	ACE_Locking_GlobalRange_Set_WrLocked              = Base_ACETable.Row([4]byte{0x00, 0x03, 0xE8, 0x00}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_Locking_GlobalRange_Set_WrLocked"
	ACE_Locking_GlblRng_Admins_Set                    = Base_ACETable.Row([4]byte{0x00, 0x03, 0xF0, 0x00}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_Locking_GlblRng_Admins_Set"
	ACE_DataStore_Get_All                             = Base_ACETable.Row([4]byte{0x00, 0x03, 0xFC, 0x00}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_DataStore_Get_All"
	ACE_DataStore_Set_All                             = Base_ACETable.Row([4]byte{0x00, 0x03, 0xFC, 0x01}) // Ref: Pyrite SSC v2.01 §4.3.1.7, Table 37 "ACE_DataStore_Set_All"
)
