// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package method

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/stream"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// unhex decodes a hex string with spaces, as the test vectors are
// written.
func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad test vector %q: %v", s, err)
	}
	return b
}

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

// TestOptionalParameterNames builds Session Manager calls with named
// optional parameters and compares them with the examples of the Opal
// Application Note: Properties with HostProperties (Table 2), and
// StartSession on the Admin SP with HostChallenge and HostSigningAuthority
// (Table 11).
//
// Ref: Core Spec §3.2.4.1; §5.2.2.1; §5.2.3.1. TCG Storage Application
// Note: Encrypting Drives Compliant with Opal SSC v1.00 r1.00, §3.2.1.2.1,
// Table 2; §3.2.3.4, Table 11.
func TestOptionalParameterNames(t *testing.T) {
	t.Run("Properties", func(t *testing.T) {
		mc := NewMethodCall(uid.InvokeIDSMU, uid.MethodIDSMProperties, 0)
		mc.StartOptionalParameter(PropertiesHostProperties, "HostProperties")
		mc.StartList()
		mc.NamedUInt("MaxComPacketSize", 4096)
		mc.NamedUInt("MaxResponseComPacketSize", 4096)
		mc.NamedUInt("MaxPacketSize", 4076)
		mc.NamedUInt("MaxIndTokenSize", 4040)
		mc.NamedUInt("MaxPackets", 1)
		mc.NamedUInt("MaxSubpackets", 1)
		mc.NamedUInt("MaxMethods", 1)
		mc.EndList()
		mc.EndOptionalParameter()
		want := unhex(t, "F8 A8 00 00 00 00 00 00 00 FF A8 00 00 00 00 00 00 FF 01 F0 F2 00 F0"+
			"F2 D0 10 4D 61 78 43 6F 6D 50 61 63 6B 65 74 53 69 7A 65 82 10 00 F3"+
			"F2 D0 18 4D 61 78 52 65 73 70 6F 6E 73 65 43 6F 6D 50 61 63 6B 65 74 53 69 7A 65 82 10 00 F3"+
			"F2 AD 4D 61 78 50 61 63 6B 65 74 53 69 7A 65 82 0F EC F3"+
			"F2 AF 4D 61 78 49 6E 64 54 6F 6B 65 6E 53 69 7A 65 82 0F C8 F3"+
			"F2 AA 4D 61 78 50 61 63 6B 65 74 73 01 F3"+
			"F2 AD 4D 61 78 53 75 62 70 61 63 6B 65 74 73 01 F3"+
			"F2 AA 4D 61 78 4D 65 74 68 6F 64 73 01 F3"+
			"F1 F3 F1 F9 F0 00 00 00 F1")
		if got, err := mc.MarshalBinary(); err != nil || !bytes.Equal(got, want) {
			t.Errorf("Properties =\n% x, %v\nwant\n% x", got, err, want)
		}
	})
	t.Run("StartSession", func(t *testing.T) {
		mc := NewMethodCall(uid.InvokeIDSMU, uid.MethodIDSMStartSession, 0)
		mc.UInt(1)
		mc.Bytes(uid.AdminSP[:])
		mc.Bool(true)
		mc.StartOptionalParameter(StartSessionHostChallenge, "HostChallenge")
		mc.Bytes([]byte("<MSID_password>"))
		mc.EndOptionalParameter()
		mc.StartOptionalParameter(StartSessionHostSigningAuthority, "HostSigningAuthority")
		mc.Bytes(uid.AuthoritySID[:])
		mc.EndOptionalParameter()
		want := unhex(t, "F8 A8 00 00 00 00 00 00 00 FF A8 00 00 00 00 00 00 FF 02 F0"+
			"01 A8 00 00 02 05 00 00 00 01 01"+
			"F2 00 AF 3C 4D 53 49 44 5F 70 61 73 73 77 6F 72 64 3E F3"+
			"F2 03 A8 00 00 00 09 00 00 00 06 F3"+
			"F1 F9 F0 00 00 00 F1")
		if got, err := mc.MarshalBinary(); err != nil || !bytes.Equal(got, want) {
			t.Errorf("StartSession =\n% x, %v\nwant\n% x", got, err, want)
		}
	})
}

// TestMethodResponse encodes responses to methods invoked within a
// session and compares them with the Opal Application Note: an empty
// result list (Table 5) and the PIN of C_PIN_MSID as the named value of
// column 3 (Table 10). A failed method returns its status, written by
// hand from the method encoding.
//
// Ref: Core Spec §3.2.4.2 "Method Encoding"; Table 166. TCG Storage
// Application Note: Encrypting Drives Compliant with Opal SSC v1.00 r1.00,
// §3.2.2.2, Table 5; §3.2.3.2, Table 10.
func TestMethodResponse(t *testing.T) {
	pin := NewMethodResponse()
	pin.StartList()
	pin.Token(stream.StartName)
	pin.UInt(3)
	pin.Bytes([]byte("<MSID_password>"))
	pin.Token(stream.EndName)
	pin.EndList()
	tests := []struct {
		name   string
		r      *MethodResponse
		status Status
		want   string
	}{
		{"no results", NewMethodResponse(), StatusSuccess, "F0 F1 F9 F0 00 00 00 F1"},
		{"PIN", pin, StatusSuccess, "F0 F0 F2 03 AF 3C 4D 53 49 44 5F 70 61 73 73 77 6F 72 64 3E F3 F1 F1 F9 F0 00 00 00 F1"},
		{"NOT_AUTHORIZED", NewMethodResponse(), StatusNotAuthorized, "F0 F1 F9 F0 01 00 00 F1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.r.MarshalBinaryWithStatus(tc.status)
			if want := unhex(t, tc.want); err != nil || !bytes.Equal(got, want) {
				t.Errorf("MarshalBinaryWithStatus = % x, %v; want % x", got, err, want)
			}
		})
	}
	if got, err := NewMethodResponse().MarshalBinary(); err != nil || !bytes.Equal(got, unhex(t, tests[0].want)) {
		t.Errorf("MarshalBinary = % x, %v; want %s", got, err, tests[0].want)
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
