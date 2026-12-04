// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package schema

// The columns of the TPerInfo table, which describes the TPer: those of
// Core Spec Table 211, and the column that Pyrite and Opal add to enable
// the TPER_RESET command.
//
// Ref: Core Spec §5.4.2.1, Table 211; Pyrite SSC v2.01 §4.2.3.1, Table 24.
const (
	TPerInfoUID                     = 0x00
	TPerInfoBytes                   = 0x01
	TPerInfoGUDID                   = 0x02
	TPerInfoGeneration              = 0x03
	TPerInfoFirmwareVersion         = 0x04
	TPerInfoProtocolVersion         = 0x05
	TPerInfoSpaceForIssuance        = 0x06
	TPerInfoSSC                     = 0x07
	TPerInfoProgrammaticResetEnable = 0x08
)

// The columns of the Template table, which describes the templates that
// the TPer's SPs can incorporate.
//
// Ref: Core Spec "SPs on the TPer Group - Template", Table 214.
const (
	TemplateUID            = 0x00
	TemplateName           = 0x01
	TemplateRevisionNumber = 0x02
	TemplateInstances      = 0x03
	TemplateMaxInstances   = 0x04
)

// The columns of the SP table, which describes the SPs of the TPer.
//
// Ref: Core Spec §5.4.2.4, Table 215.
const (
	SPUID            = 0x00
	SPName           = 0x01
	SPORG            = 0x02
	SPEffectiveAuth  = 0x03
	SPDateofIssue    = 0x04
	SPBytes          = 0x05
	SPLifeCycleState = 0x06
	SPFrozen         = 0x07
)

// The columns of the DataRemovalMechanism table, which Pyrite adds to the
// Admin SP to select the mechanism with which Revert and RevertSP remove
// data.
//
// Ref: Pyrite SSC v2.01 §4.2.6.1, Table 30.
const (
	DataRemovalMechanismUID                        = 0x00
	DataRemovalMechanismActiveDataRemovalMechanism = 0x01
)
