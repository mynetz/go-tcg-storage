// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package method

import (
	"bytes"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// TestMarshalBinaryWithStatus encodes a Properties call without
// parameters, with the status SUCCESS and with INVALID_PARAMETER, written
// by hand from the method encoding of the Core Spec.
//
// Ref: Core Spec §3.2.4.2 "Method Encoding"; §5.2.2.1; Table 166.
func TestMarshalBinaryWithStatus(t *testing.T) {
	head := []byte{
		0xF8,                                                 // Call
		0xA8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, // InvokingID: SMUID
		0xA8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x01, // MethodID: Properties
		0xF0, 0xF1, // Parameters: empty list
		0xF9, // End of Data
	}
	tests := []struct {
		name   string
		status Status
		list   []byte
	}{
		{"SUCCESS", StatusSuccess, []byte{0xF0, 0x00, 0x00, 0x00, 0xF1}},
		{"INVALID_PARAMETER", StatusInvalidParameter, []byte{0xF0, 0x0C, 0x00, 0x00, 0xF1}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mc := NewMethodCall(uid.InvokeIDSMU, uid.MethodIDSMProperties, 0)
			got, err := mc.MarshalBinaryWithStatus(tc.status)
			if err != nil {
				t.Fatalf("MarshalBinaryWithStatus error = %v", err)
			}
			if want := append(bytes.Clone(head), tc.list...); !bytes.Equal(got, want) {
				t.Errorf("MarshalBinaryWithStatus =\n% x\nwant\n% x", got, want)
			}
		})
	}
	mc := NewMethodCall(uid.InvokeIDSMU, uid.MethodIDSMProperties, 0)
	withStatus, _ := mc.MarshalBinaryWithStatus(StatusSuccess)
	if got, err := mc.MarshalBinary(); err != nil || !bytes.Equal(got, withStatus) {
		t.Errorf("MarshalBinary = % x, %v; want % x", got, err, withStatus)
	}
}

// TestStatus checks the value and name of every status code against
// Table 166, and that MethodStatusCodeMap reports the same name.
//
// Ref: Core Spec §5.1.5, Table 166.
func TestStatus(t *testing.T) {
	tests := []struct {
		s     Status
		value uint
		name  string
	}{
		{StatusSuccess, 0x00, "SUCCESS"},
		{StatusNotAuthorized, 0x01, "NOT_AUTHORIZED"},
		{StatusSPBusy, 0x03, "SP_BUSY"},
		{StatusSPFailed, 0x04, "SP_FAILED"},
		{StatusSPDisabled, 0x05, "SP_DISABLED"},
		{StatusSPFrozen, 0x06, "SP_FROZEN"},
		{StatusNoSessionsAvailable, 0x07, "NO_SESSIONS_AVAILABLE"},
		{StatusUniquenessConflict, 0x08, "UNIQUENESS_CONFLICT"},
		{StatusInsufficientSpace, 0x09, "INSUFFICIENT_SPACE"},
		{StatusInsufficientRows, 0x0A, "INSUFFICIENT_ROWS"},
		{StatusInvalidParameter, 0x0C, "INVALID_PARAMETER"},
		{StatusTPerMalfunction, 0x0F, "TPER_MALFUNCTION"},
		{StatusTransactionFailure, 0x10, "TRANSACTION_FAILURE"},
		{StatusResponseOverflow, 0x11, "RESPONSE_OVERFLOW"},
		{StatusAuthorityLockedOut, 0x12, "AUTHORITY_LOCKED_OUT"},
		{StatusFail, 0x3F, "FAIL"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if uint(tc.s) != tc.value || tc.s.String() != tc.name {
				t.Errorf("status = 0x%02x %q, want 0x%02x %q", uint(tc.s), tc.s, tc.value, tc.name)
			}
			if err := MethodStatusCodeMap[tc.value]; err == nil || err.Error() != "method returned status "+tc.name {
				t.Errorf("MethodStatusCodeMap[0x%02x] = %v, want the name %s", tc.value, err, tc.name)
			}
		})
	}
	for s, want := range map[Status]string{0x02: "OBSOLETE", 0x0D: "OBSOLETE", 0x0E: "OBSOLETE", 0x40: "status 0x40"} {
		if got := s.String(); got != want {
			t.Errorf("Status(0x%02x).String() = %q, want %q", uint(s), got, want)
		}
	}
}
