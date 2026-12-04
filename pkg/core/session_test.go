// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package core

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// scriptDrive implements drive.DriveIntf with a script of IFRecv
// responses, which it returns in order and then answers with zeros, an
// empty ComPacket. It records every IFSend.
type scriptDrive struct {
	recv  [][]byte
	sends [][]byte
}

func (d *scriptDrive) IFRecv(_ drive.SecurityProtocol, _ uint16, data *[]byte) error {
	clear(*data)
	if len(d.recv) > 0 {
		copy(*data, d.recv[0])
		d.recv = d.recv[1:]
	}
	return nil
}

func (d *scriptDrive) IFSend(_ drive.SecurityProtocol, _ uint16, data []byte) error {
	d.sends = append(d.sends, bytes.Clone(data))
	return nil
}
func (d *scriptDrive) Identify() (*drive.Identity, error) { return nil, nil }
func (d *scriptDrive) SerialNumber() ([]byte, error)      { return nil, nil }
func (d *scriptDrive) Close() error                       { return nil }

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

// TestNewSessionStartSession opens a session to the Admin SP with a
// password for SID, as the Opal Application Note does, and compares the
// IF-SEND with its Table 11: StartSession with HostChallenge and
// HostSigningAuthority, padded with zeros to 512 bytes. The drive answers
// with the SyncSession of Table 4, and the session takes its TSN.
//
// Ref: Core Spec §5.2.3.1, §5.2.3.2; §3.2.4.1. TCG Storage Application
// Note: Encrypting Drives Compliant with Opal SSC v1.00 r1.00, §3.2.2.1,
// Table 4; §3.2.3.4, Table 11.
func TestNewSessionStartSession(t *testing.T) {
	syncSession := unhex(t, "00000000 07FE0000 00000000 00000000 0000004C"+
		"00000000 00000000 00000000 0000 0000 00000000 00000034"+
		"000000000000 0000 00000025"+
		"F8 A8 00 00 00 00 00 00 00 FF A8 00 00 00 00 00 00 FF 03"+
		"F0 84 00 00 00 01 84 00 00 10 01 F1 F9 F0 00 00 00 F1 000000")
	d := &scriptDrive{recv: [][]byte{nil, syncSession}}
	cs := &ControlSession{Session: Session{
		d: d, c: NewPlainCommunication(d, InitialHostProperties, InitialTPerProperties), ComID: 0x07FE,
	}}

	s, err := cs.NewSession(uid.AdminSP, WithHSN(1),
		WithPassword([]byte("<MSID_password>")), WithAuthority(uid.AuthoritySID))
	if err != nil {
		t.Fatalf("NewSession error = %v", err)
	}
	if s.TSN != 0x1001 || s.HSN != 1 {
		t.Errorf("session TSN, HSN = 0x%x, %d; want 0x1001, 1", s.TSN, s.HSN)
	}
	startSession := unhex(t, "00000000 07FE0000 00000000 00000000 0000006C"+
		"00000000 00000000 00000000 0000 0000 00000000 00000054"+
		"000000000000 0000 00000045"+
		"F8 A8 00 00 00 00 00 00 00 FF A8 00 00 00 00 00 00 FF 02 F0"+
		"01 A8 00 00 02 05 00 00 00 01 01"+
		"F2 00 AF 3C 4D 53 49 44 5F 70 61 73 73 77 6F 72 64 3E F3"+
		"F2 03 A8 00 00 00 09 00 00 00 06 F3"+
		"F1 F9 F0 00 00 00 F1 000000")
	want := append(startSession, make([]byte, 512-len(startSession))...)
	if len(d.sends) != 1 || !bytes.Equal(d.sends[0], want) {
		t.Errorf("IFSend =\n% x\nwant\n% x", d.sends, want)
	}
}
