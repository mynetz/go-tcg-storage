// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package core

import (
	"bytes"
	"errors"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/comid"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// comIDDrive is a drive that records the IF-SEND of a HANDLE_COMID_REQUEST
// and answers every IF-RECV with a canned GET_COMID_RESPONSE, written into
// the caller's buffer as real drives do.
type comIDDrive struct {
	resp  []byte
	proto drive.SecurityProtocol
	sps   uint16
	sent  []byte
}

func (d *comIDDrive) IFSend(proto drive.SecurityProtocol, sps uint16, data []byte) error {
	d.proto, d.sps, d.sent = proto, sps, bytes.Clone(data)
	return nil
}

func (d *comIDDrive) IFRecv(_ drive.SecurityProtocol, _ uint16, data *[]byte) error {
	copy(*data, d.resp)
	return nil
}

func (d *comIDDrive) Identify() (*drive.Identity, error) { return nil, nil }
func (d *comIDDrive) SerialNumber() ([]byte, error)      { return nil, nil }
func (d *comIDDrive) Close() error                       { return nil }

// response encodes a GET_COMID_RESPONSE for a comIDDrive.
//
// Parameters:
//   - t: the test, failed if r cannot be encoded.
//   - r: the response.
//
// Returns the encoded response.
func response(t *testing.T, r comid.Response) []byte {
	t.Helper()
	b, err := r.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	return b
}

// verifyResponse encodes a VERIFY_COMID_VALID response that reports state
// for the ComID 0x1000.
func verifyResponse(t *testing.T, state comid.State) []byte {
	t.Helper()
	data, err := comid.VerifyComIDValid{State: state}.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	return response(t, comid.Response{
		ExtendedComID: comid.ExtendedComID{ComID: 0x1000},
		Code:          comid.RequestVerifyComIDValid,
		Data:          data,
	})
}

// stackResetResponse encodes a STACK_RESET response with the given data
// for the ComID 0x1000.
func stackResetResponse(t *testing.T, data []byte) []byte {
	t.Helper()
	return response(t, comid.Response{
		ExtendedComID: comid.ExtendedComID{ComID: 0x1000},
		Code:          comid.RequestStackReset,
		Data:          data,
	})
}

// TestHandleComIDRequest checks the IF-SEND of a HANDLE_COMID_REQUEST and
// the data returned from its response.
//
// Ref: Core Spec §3.3.4.7.1; §3.3.4.7.5, Tables 35 and 36.
func TestHandleComIDRequest(t *testing.T) {
	d := &comIDDrive{resp: stackResetResponse(t, []byte{0, 0, 0, 0})}
	data, err := HandleComIDRequest(d, ComID(0x1000|0x0001<<16), ComIDRequestStackReset)
	if err != nil {
		t.Fatalf("HandleComIDRequest: %v", err)
	}
	if !bytes.Equal(data, []byte{0, 0, 0, 0}) {
		t.Errorf("data = % x, want the 4 status bytes", data)
	}
	if d.proto != drive.SecurityProtocolTCGTPer || d.sps != 0x1000 {
		t.Errorf("IF-SEND on protocol %d, ComID 0x%04x, want protocol 2, ComID 0x1000", d.proto, d.sps)
	}
	want := make([]byte, 512)
	copy(want, []byte{
		0x10, 0x00, 0x00, 0x01, // Extended ComID: 0x1000, extension 0x0001
		0x00, 0x00, 0x00, 0x02, // Request Code: STACK_RESET
	})
	if !bytes.Equal(d.sent, want) {
		t.Errorf("IF-SEND payload = % x, want % x", d.sent, want)
	}
}

// TestHandleComIDRequestBeyondBuffer checks that a response announcing
// more data than the buffer holds is an error. It used to panic.
func TestHandleComIDRequestBeyondBuffer(t *testing.T) {
	resp := stackResetResponse(t, nil)
	resp[10], resp[11] = 0xFF, 0xFF
	_, err := HandleComIDRequest(&comIDDrive{resp: resp}, 0x1000, ComIDRequestStackReset)
	if !errors.Is(err, comid.ErrInvalidPayload) {
		t.Errorf("HandleComIDRequest error = %v, want %v", err, comid.ErrInvalidPayload)
	}
}

// TestIsComIDValid checks that Issued and Associated Extended ComIDs are
// valid, and the other states are not.
//
// Ref: Core Spec §3.3.3.1; §3.3.4.7.4, Table 33.
func TestIsComIDValid(t *testing.T) {
	for state, want := range map[comid.State]bool{
		comid.StateInvalid:    false,
		comid.StateInactive:   false,
		comid.StateIssued:     true,
		comid.StateAssociated: true,
	} {
		got, err := IsComIDValid(&comIDDrive{resp: verifyResponse(t, state)}, 0x1000)
		if err != nil || got != want {
			t.Errorf("IsComIDValid with state %v = %t, %v, want %t", state, got, err, want)
		}
	}
}

// TestIsComIDValidStateOnly checks that a response with just the state,
// shorter than the Core Spec defines, still answers.
func TestIsComIDValidStateOnly(t *testing.T) {
	resp := response(t, comid.Response{Code: comid.RequestVerifyComIDValid, Data: []byte{0, 0, 0, 2}})
	if got, err := IsComIDValid(&comIDDrive{resp: resp}, 0x1000); err != nil || !got {
		t.Errorf("IsComIDValid = %t, %v, want true", got, err)
	}
}

// TestIsComIDValidNoResponse checks that "No Response Available" is an
// error. It used to panic.
//
// Ref: Core Spec §3.3.4.7.3, Table 31.
func TestIsComIDValidNoResponse(t *testing.T) {
	if _, err := IsComIDValid(&comIDDrive{resp: make([]byte, 12)}, 0x1000); err == nil {
		t.Error("IsComIDValid succeeded without a response")
	}
}

// TestStackReset checks the outcomes of a STACK_RESET.
//
// Ref: Core Spec §3.3.4.7.5, Tables 31, 36 and 37.
func TestStackReset(t *testing.T) {
	tests := []struct {
		name    string
		resp    []byte
		wantErr bool
	}{
		{name: "success", resp: stackResetResponse(t, []byte{0, 0, 0, 0})},
		{name: "failure", resp: stackResetResponse(t, []byte{0, 0, 0, 1}), wantErr: true},
		{name: "pending", resp: stackResetResponse(t, nil), wantErr: true},
		{name: "no response available", resp: make([]byte, 12), wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := StackReset(&comIDDrive{resp: tc.resp}, 0x1000); (err != nil) != tc.wantErr {
				t.Errorf("StackReset error = %v, want an error: %t", err, tc.wantErr)
			}
		})
	}
}
