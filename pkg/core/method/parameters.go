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
