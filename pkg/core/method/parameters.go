// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package method

// The numbers that name the optional parameters of the Session Manager
// methods.
//
// A method takes its optional parameters as named values whose names are
// uintegers, which number the optional parameters from zero in the order
// that the method's definition lists them. Hosts of the Enterprise SSC
// name them by strings instead (MethodFlagOptionalAsName), so a caller
// passes both forms to StartOptionalParameter, which picks one.
//
// Ref: Core Spec §3.2.4.1 "Method Syntax".
const (
	// PropertiesHostProperties names the communication properties of
	// the host.
	PropertiesHostProperties = 0 // Ref: Core Spec §5.2.2.1 "Properties"

	// StartSessionHostChallenge names the password or challenge that
	// authenticates the HostSigningAuthority.
	StartSessionHostChallenge = 0 // Ref: Core Spec §5.2.3.1 "StartSession"
	// StartSessionHostExchangeAuthority names the authority whose
	// credential exchanges keys with the SP.
	StartSessionHostExchangeAuthority = 1 // Ref: Core Spec §5.2.3.1 "StartSession"
	// StartSessionHostExchangeCert names the certificate of the
	// HostExchangeAuthority.
	StartSessionHostExchangeCert = 2 // Ref: Core Spec §5.2.3.1 "StartSession"
	// StartSessionHostSigningAuthority names the authority that the
	// session authenticates at startup.
	StartSessionHostSigningAuthority = 3 // Ref: Core Spec §5.2.3.1 "StartSession"
	// StartSessionHostSigningCert names the certificate of the
	// HostSigningAuthority.
	StartSessionHostSigningCert = 4 // Ref: Core Spec §5.2.3.1 "StartSession"
	// StartSessionSessionTimeout names the session timeout that the host
	// asks for, in milliseconds.
	StartSessionSessionTimeout = 5 // Ref: Core Spec §5.2.3.1 "StartSession"
	// StartSessionTransTimeout names the transmission timeout that the
	// host asks for, in milliseconds.
	StartSessionTransTimeout = 6 // Ref: Core Spec §5.2.3.1 "StartSession"
	// StartSessionInitialCredit names the credit that the host grants the
	// TPer for the session.
	StartSessionInitialCredit = 7 // Ref: Core Spec §5.2.3.1 "StartSession"
	// StartSessionSignedHash names the signed hash of the other
	// parameters.
	StartSessionSignedHash = 8 // Ref: Core Spec §5.2.3.1 "StartSession"
)

// The numbers that name the components of the cell_block type, the list
// of named values with which Get selects the cells of a table.
//
// The components are optional; those that a host sends appear in this
// order.
//
// Ref: Core Spec §5.1.4.1; §5.1.4.2.3 "cell_block".
const (
	// CellBlockTable names the table that holds the cells.
	CellBlockTable = 0 // Ref: Core Spec §5.1.4.2.3 "cell_block"
	// CellBlockStartRow names the first row: the UID of a row of an
	// object table, or the number of a row of a byte table.
	CellBlockStartRow = 1 // Ref: Core Spec §5.1.4.2.3 "cell_block"
	// CellBlockEndRow names the number of the last row of a byte table.
	CellBlockEndRow = 2 // Ref: Core Spec §5.1.4.2.3 "cell_block"
	// CellBlockStartColumn names the number of the first column.
	CellBlockStartColumn = 3 // Ref: Core Spec §5.1.4.2.3 "cell_block"
	// CellBlockEndColumn names the number of the last column.
	CellBlockEndColumn = 4 // Ref: Core Spec §5.1.4.2.3 "cell_block"
)

// The numbers that name the optional parameters of the methods of tables,
// objects and SPs.
//
// Ref: Core Spec §3.2.4.1 "Method Syntax".
const (
	// SetWhere names the row of an object table, or the first row of a
	// byte table, that Set writes.
	SetWhere = 0 // Ref: Core Spec §5.3.3.7 "Set"
	// SetValues names the values that Set writes.
	SetValues = 1 // Ref: Core Spec §5.3.3.7 "Set"

	// NextWhere names the row after which Next starts.
	NextWhere = 0 // Ref: Core Spec §5.3.3.8 "Next"
	// NextCount names the number of rows that Next returns at most.
	NextCount = 1 // Ref: Core Spec §5.3.3.8 "Next"

	// AuthenticateProof names the password, or the response to a
	// challenge, that authenticates the authority.
	AuthenticateProof = 0 // Ref: Core Spec §5.3.3.12 "Authenticate"

	// RandomBufferOut names the cells in which Random stores the random
	// bytes instead of returning them.
	RandomBufferOut = 0 // Ref: Core Spec §5.6.4.1 "Random"
)
