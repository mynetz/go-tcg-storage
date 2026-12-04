// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package uid

var (
	Admin_TPerInfoObj       RowUID = Admin_TPerInfoTable.Row([4]byte{0x00, 0x03, 0x00, 0x01})
	Admin_C_PIN_MSIDRow     RowUID = Admin_C_PINTable.Row([4]byte{0x00, 0x00, 0x84, 0x02})
	Admin_C_PIN_SIDRow      RowUID = Admin_C_PINTable.Row([4]byte{0x00, 0x00, 0x00, 0x01})
	Admin_C_Pin_BandMaster0 RowUID = Admin_C_PINTable.Row([4]byte{0x00, 0x00, 0x80, 0x01})
	Admin_C_Pin_EraseMaster RowUID = Admin_C_PINTable.Row([4]byte{0x00, 0x00, 0x84, 0x01})

	LockingInfoObj           RowUID = [8]byte{0x00, 0x00, 0x08, 0x01, 0x00, 0x00, 0x00, 0x01}
	EnterpriseLockingInfoObj RowUID = [8]byte{0x00, 0x00, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00}
	MBRControlObj            RowUID = [8]byte{0x00, 0x00, 0x08, 0x03, 0x00, 0x00, 0x00, 0x01}

	LockingRange1 RowUID = [8]byte{0x00, 0x00, 0x08, 0x02, 0x00, 0x03, 0x00, 0x01}
)

// Objects of the Admin SP that Pyrite preconfigures and the variables
// above do not name. The SP objects of the Admin SP's SP table are the
// SPIDs AdminSP and LockingSP.
var (
	Base_SPInfoObj                = Base_SPInfoTable.Row([4]byte{0x00, 0x00, 0x00, 0x01})                // Ref: Pyrite SSC v2.01 §4.2.1.1, Table 16
	Admin_TemplateBaseObj         = Admin_TemplateTable.Row([4]byte{0x00, 0x00, 0x00, 0x01})             // Ref: Pyrite SSC v2.01 §4.2.3.2, Table 26 "Base"
	Admin_TemplateAdminObj        = Admin_TemplateTable.Row([4]byte{0x00, 0x00, 0x00, 0x02})             // Ref: Pyrite SSC v2.01 §4.2.3.2, Table 26 "Admin"
	Admin_TemplateLockingObj      = Admin_TemplateTable.Row([4]byte{0x00, 0x00, 0x00, 0x06})             // Ref: Pyrite SSC v2.01 §4.2.3.2, Table 26 "Locking"
	Admin_DataRemovalMechanismObj = Admin_DataRemovalMechanismTable.Row([4]byte{0x00, 0x00, 0x00, 0x01}) // Ref: Pyrite SSC v2.01 §4.2.7.1, Table 31
)

// Admin_C_PIN_Admin1Row is the C_PIN_Admin1 of the Locking SP.
//
// Deprecated: The Admin SP's C_PIN_Admin1, which Pyrite makes optional,
// is 00 00 00 0B 00 00 02 01. Use Locking_C_PIN_Admin1Row.
var Admin_C_PIN_Admin1Row RowUID = Locking_C_PIN_Admin1Row

// The credentials of the Locking SP that Pyrite preconfigures.
var (
	Locking_C_PIN_Admin1Row = Admin_C_PINTable.Row([4]byte{0x00, 0x01, 0x00, 0x01}) // Ref: Pyrite SSC v2.01 §4.3.1.9, Table 39 "C_PIN_Admin1"
	Locking_C_PIN_User1Row  = Admin_C_PINTable.Row([4]byte{0x00, 0x03, 0x00, 0x01}) // Ref: Pyrite SSC v2.01 §4.3.1.9, Table 39 "C_PIN_User1"
	Locking_C_PIN_User2Row  = Admin_C_PINTable.Row([4]byte{0x00, 0x03, 0x00, 0x02}) // Ref: Pyrite SSC v2.01 §4.3.1.9, Table 39 "C_PIN_User2"
)
