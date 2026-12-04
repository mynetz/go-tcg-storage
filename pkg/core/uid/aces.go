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
