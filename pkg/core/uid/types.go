// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package uid

// TypeUID is the UID of a type, an object of the Type table that
// describes the values of a column or parameter.
//
// Ref: Core Spec §5.1.3; §5.3.2.5.
type TypeUID UID

// The types that name the options of the Alternative types of the Admin
// SP's tables: those of ACE_expression, the elements of the Boolean
// expression of an ACE, and those of table_or_object_ref, the InvokingID
// of an AccessControl association.
var (
	TypeAuthorityObjectRef = TypeUID{0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x0C, 0x05} // Ref: Core Spec §5.1.3.9, Table 57 "Authority_object_ref"
	TypeBooleanACE         = TypeUID{0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x04, 0x0E} // Ref: Core Spec §5.1.3.11, Table 60 "boolean_ACE"
	TypeObjectRef          = TypeUID{0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x0F, 0x02} // Ref: Core Spec §5.1.3.61, Table 119 "object_ref"
	TypeTableRef           = TypeUID{0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x0F, 0x03} // Ref: Core Spec §5.1.3.77, Table 141 "table_ref"
)

// HalfUID returns the last four bytes of the type's UID.
//
// Returns the half_uid, the name of the Named value in which a value of
// an Alternative type is encoded: the half_uid of the type of the option
// that the value takes.
//
// Ref: Core Spec §5.1.2 item c "Alternative types".
func (t TypeUID) HalfUID() [4]byte {
	return [4]byte(t[4:])
}
