// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package drive

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

// tcgProtocolList is the supported security protocol list of a TCG
// Storage device: protocols 0x00, 0x01 and 0x02, laid out per SPC-4
// Table 512.
var tcgProtocolList = []byte{
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Reserved
	0x00, 0x03, // List length
	0x00, 0x01, 0x02, // Protocols in ascending order
}

// TestEncodeSecurityProtocolList encodes a list given out of order.
//
// Ref: SPC-4 §7.7.1.3, Table 512.
func TestEncodeSecurityProtocolList(t *testing.T) {
	got, err := EncodeSecurityProtocolList([]SecurityProtocol{
		SecurityProtocolTCGTPer, SecurityProtocolInformation, SecurityProtocolTCGManagement,
	})
	if err != nil {
		t.Fatalf("EncodeSecurityProtocolList: %v", err)
	}
	if !bytes.Equal(got, tcgProtocolList) {
		t.Errorf("EncodeSecurityProtocolList = % x, want % x", got, tcgProtocolList)
	}
}

// TestEncodeSecurityProtocolListErrors covers lists that cannot be
// encoded.
//
// Ref: SPC-4 §7.7.1.3, Table 512.
func TestEncodeSecurityProtocolListErrors(t *testing.T) {
	tests := []struct {
		name   string
		protos []SecurityProtocol
	}{
		{name: "empty", protos: nil},
		{name: "without 0x00", protos: []SecurityProtocol{SecurityProtocolTCGManagement}},
		{name: "duplicate", protos: []SecurityProtocol{0, 1, 1}},
		{name: "above 0xFF", protos: []SecurityProtocol{0, 0x100}},
		{name: "negative", protos: []SecurityProtocol{0, -1}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := EncodeSecurityProtocolList(tc.protos); !errors.Is(err, ErrInvalidSecurityProtocolList) {
				t.Errorf("EncodeSecurityProtocolList error = %v, want %v", err, ErrInvalidSecurityProtocolList)
			}
		})
	}
}

// TestParseSecurityProtocolList parses a list from a padded host buffer.
//
// Ref: SPC-4 §7.7.1.3, Table 512.
func TestParseSecurityProtocolList(t *testing.T) {
	buf := make([]byte, 512)
	copy(buf, tcgProtocolList)
	got, err := ParseSecurityProtocolList(buf)
	if err != nil {
		t.Fatalf("ParseSecurityProtocolList: %v", err)
	}
	want := []SecurityProtocol{
		SecurityProtocolInformation, SecurityProtocolTCGManagement, SecurityProtocolTCGTPer,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseSecurityProtocolList = %v, want %v", got, want)
	}
}

// TestParseSecurityProtocolListErrors covers responses that cannot be
// parsed.
func TestParseSecurityProtocolListErrors(t *testing.T) {
	tests := []struct {
		name string
		b    []byte
	}{
		{name: "shorter than header", b: tcgProtocolList[:7]},
		{name: "list beyond buffer", b: tcgProtocolList[:10]},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseSecurityProtocolList(tc.b); !errors.Is(err, ErrInvalidSecurityProtocolList) {
				t.Errorf("ParseSecurityProtocolList error = %v, want %v", err, ErrInvalidSecurityProtocolList)
			}
		})
	}
}

// listDrive is a DriveIntf whose IFRecv returns a fixed response, filled
// into the caller's buffer as real drives do.
type listDrive struct {
	resp []byte
}

func (d *listDrive) IFRecv(_ SecurityProtocol, _ uint16, data *[]byte) error {
	copy(*data, d.resp)
	return nil
}

func (d *listDrive) IFSend(SecurityProtocol, uint16, []byte) error { return nil }
func (d *listDrive) Identify() (*Identity, error)                  { return nil, nil }
func (d *listDrive) SerialNumber() ([]byte, error)                 { return nil, nil }
func (d *listDrive) Close() error                                  { return nil }

// TestSecurityProtocols asks a drive for its supported security protocols.
//
// Ref: SPC-4 §7.7.1.3, Table 512.
func TestSecurityProtocols(t *testing.T) {
	got, err := SecurityProtocols(&listDrive{resp: tcgProtocolList})
	if err != nil {
		t.Fatalf("SecurityProtocols: %v", err)
	}
	want := []SecurityProtocol{
		SecurityProtocolInformation, SecurityProtocolTCGManagement, SecurityProtocolTCGTPer,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SecurityProtocols = %v, want %v", got, want)
	}
}
