// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package schema

// The columns of the Table table, which describes the tables of an SP:
// those of Core Spec Table 171, and the granularities of byte table access
// that Pyrite and Opal add.
//
// Ref: Core Spec §5.3.2.3, Table 171; Pyrite SSC v2.01 §5.3.1, Table 45.
const (
	TableUID                          = 0x00
	TableName                         = 0x01
	TableCommonName                   = 0x02
	TableTemplateID                   = 0x03
	TableKind                         = 0x04
	TableColumn                       = 0x05
	TableNumColumns                   = 0x06
	TableRows                         = 0x07
	TableRowsFree                     = 0x08
	TableRowBytes                     = 0x09
	TableLastID                       = 0x0A
	TableMinSize                      = 0x0B
	TableMaxSize                      = 0x0C
	TableMandatoryWriteGranularity    = 0x0D
	TableRecommendedAccessGranularity = 0x0E
)

// The columns of the SPInfo table, which describes the SP itself.
//
// Ref: Core Spec §5.3.2.1, Table 169.
const (
	SPInfoUID              = 0x00
	SPInfoSPID             = 0x01
	SPInfoName             = 0x02
	SPInfoSize             = 0x03
	SPInfoSizeInUse        = 0x04
	SPInfoSPSessionTimeout = 0x05
	SPInfoEnabled          = 0x06
)

// The columns of the SPTemplates table, which lists the templates that an
// SP incorporates.
//
// Ref: Core Spec §5.3.2.2, Table 170.
const (
	SPTemplatesUID        = 0x00
	SPTemplatesTemplateID = 0x01
	SPTemplatesName       = 0x02
	SPTemplatesVersion    = 0x03
)

// The columns of the MethodID table, which lists the methods that can be
// invoked within a session to an SP.
//
// Ref: Core Spec §5.3.2.6, Table 174.
const (
	MethodIDUID        = 0x00
	MethodIDName       = 0x01
	MethodIDCommonName = 0x02
	MethodIDTemplateID = 0x03
)

// The columns of the AccessControl table, which holds the access control
// list of each method that can be invoked on an SP, table or object.
//
// Ref: Core Spec §5.3.2.7, Table 175.
const (
	AccessControlUID             = 0x00
	AccessControlInvokingID      = 0x01
	AccessControlMethodID        = 0x02
	AccessControlCommonName      = 0x03
	AccessControlACL             = 0x04
	AccessControlLog             = 0x05
	AccessControlAddACEACL       = 0x06
	AccessControlRemoveACEACL    = 0x07
	AccessControlGetACLACL       = 0x08
	AccessControlDeleteMethodACL = 0x09
	AccessControlAddACELog       = 0x0A
	AccessControlRemoveACELog    = 0x0B
	AccessControlGetACLLog       = 0x0C
	AccessControlDeleteMethodLog = 0x0D
	AccessControlLogTo           = 0x0E
)

// The columns of the ACE table, whose objects grant access to the
// authorities that satisfy a Boolean expression.
//
// Ref: Core Spec §5.3.2.9, Table 177.
const (
	ACEUID         = 0x00
	ACEName        = 0x01
	ACECommonName  = 0x02
	ACEBooleanExpr = 0x03
	ACEColumns     = 0x04
)

// The columns of the Authority table, which describes the authorities
// that can be authenticated to an SP.
//
// Ref: Core Spec §5.3.2.10, Table 178.
const (
	AuthorityUID                = 0x00
	AuthorityName               = 0x01
	AuthorityCommonName         = 0x02
	AuthorityIsClass            = 0x03
	AuthorityClass              = 0x04
	AuthorityEnabled            = 0x05
	AuthoritySecure             = 0x06
	AuthorityHashAndSign        = 0x07
	AuthorityPresentCertificate = 0x08
	AuthorityOperation          = 0x09
	AuthorityCredential         = 0x0A
	AuthorityResponseSign       = 0x0B
	AuthorityResponseExch       = 0x0C
	AuthorityClockStart         = 0x0D
	AuthorityClockEnd           = 0x0E
	AuthorityLimit              = 0x0F
	AuthorityUses               = 0x10
	AuthorityLog                = 0x11
	AuthorityLogTo              = 0x12
)

// The columns of the C_PIN table, whose objects are the passwords of the
// authorities that authenticate with one.
//
// Ref: Core Spec §5.3.2.12, Table 181.
const (
	CPINUID         = 0x00
	CPINName        = 0x01
	CPINCommonName  = 0x02
	CPINPIN         = 0x03
	CPINCharSet     = 0x04
	CPINTryLimit    = 0x05
	CPINTries       = 0x06
	CPINPersistence = 0x07
)
