// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// fakeDrive implements drive.DriveIntf with a canned IFRecv response or
// error, and records the last IFSend. The remaining methods exist purely
// to satisfy the interface.
type fakeDrive struct {
	recv []byte
	err  error

	sentProto drive.SecurityProtocol
	sentSPS   uint16
	sent      []byte
}

func (f *fakeDrive) IFRecv(_ drive.SecurityProtocol, _ uint16, data *[]byte) error {
	if f.err != nil {
		return f.err
	}
	// Mirror nvme_nix.go / scsi_nix.go: write into the caller-provided
	// backing slice without resizing it.
	copy(*data, f.recv)
	return nil
}

func (f *fakeDrive) IFSend(proto drive.SecurityProtocol, sps uint16, data []byte) error {
	f.sentProto, f.sentSPS, f.sent = proto, sps, bytes.Clone(data)
	return nil
}
func (f *fakeDrive) Identify() (*drive.Identity, error) { return nil, nil }
func (f *fakeDrive) SerialNumber() ([]byte, error)      { return nil, nil }
func (f *fakeDrive) Close() error                       { return nil }

// TestSend pins the ComPacket that Send builds for a session, written by
// hand from the Core Spec: one Packet with the session numbers, one Data
// SubPacket with its pad, and zeros up to 512 bytes. Sequence numbers are
// not negotiated, so SeqNumber is zero.
//
// Ref: Core Spec §3.2.3.2, Table 17; §3.2.3.3, Table 18; §3.2.3.4.1,
// Table 20; §5.2.2.4.1.9.
func TestSend(t *testing.T) {
	d := &fakeDrive{}
	c := NewPlainCommunication(d, InitialHostProperties, InitialTPerProperties)
	ses := &Session{ComID: 0x0001_07FE, TSN: 0x1001, HSN: 0x0105}
	if err := c.Send(ses, []byte{0xF8, 0xA0, 0xF0, 0xF1, 0xF9}); err != nil {
		t.Fatalf("Send error = %v", err)
	}
	want := []byte{
		0x00, 0x00, 0x00, 0x00, // ComPacket: Reserved
		0x07, 0xFE, // ComID
		0x00, 0x01, // ComID Extension
		0x00, 0x00, 0x00, 0x00, // OutstandingData
		0x00, 0x00, 0x00, 0x00, // MinTransfer
		0x00, 0x00, 0x00, 0x2C, // Length: 24 + 20
		0x00, 0x00, 0x10, 0x01, // Packet: TSN
		0x00, 0x00, 0x01, 0x05, // HSN
		0x00, 0x00, 0x00, 0x00, // SeqNumber
		0x00, 0x00, // Reserved
		0x00, 0x00, // AckType
		0x00, 0x00, 0x00, 0x00, // Acknowledgement
		0x00, 0x00, 0x00, 0x14, // Length: 12 + 5 + 3
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // SubPacket: Reserved
		0x00, 0x00, // Kind: Data
		0x00, 0x00, 0x00, 0x05, // Length
		0xF8, 0xA0, 0xF0, 0xF1, 0xF9, // Data
		0x00, 0x00, 0x00, // Pad
	}
	want = append(want, make([]byte, 512-len(want))...)
	if d.sentProto != drive.SecurityProtocolTCGManagement || d.sentSPS != 0x07FE {
		t.Errorf("IFSend on protocol %v, ComID 0x%04x; want %v, 0x07FE", d.sentProto, d.sentSPS, drive.SecurityProtocolTCGManagement)
	}
	if !bytes.Equal(d.sent, want) {
		t.Errorf("IFSend data =\n% x\nwant\n% x", d.sent, want)
	}
}

// buildWire encodes a full ComPacket/Packet/SubPacket header stack followed
// by an optional payload. Length fields are written verbatim so the test
// code can construct arbitrary (including malformed) responses; their
// offsets are those of Core Spec Tables 17, 18 and 20.
func buildWire(t *testing.T, comLen, pktLen uint32, subKind uint16, subLen uint32, payload []byte) []byte {
	t.Helper()
	b := make([]byte, 20+24+12)
	binary.BigEndian.PutUint32(b[16:20], comLen)       // ComPacket Length
	binary.BigEndian.PutUint32(b[20+20:20+24], pktLen) // Packet Length
	binary.BigEndian.PutUint16(b[44+6:44+8], subKind)  // SubPacket Kind
	binary.BigEndian.PutUint32(b[44+8:44+12], subLen)  // SubPacket Length
	return append(b, payload...)
}

func newTestCom(d drive.DriveIntf, maxCom, maxPkt uint) *plainCom {
	return &plainCom{
		d: d,
		hp: HostProperties{
			MaxComPacketSize: maxCom,
			MaxPacketSize:    maxPkt,
		},
	}
}

// TestReceive_IFRecvError verifies that errors from the underlying driver
// are propagated untouched.
func TestReceive_IFRecvError(t *testing.T) {
	sentinel := errors.New("driver boom")
	c := newTestCom(&fakeDrive{err: sentinel}, 2048, 1024)
	_, err := c.Receive(&Session{})
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want %v", err, sentinel)
	}
}

// TestReceive_HappyPath exercises the standard data-subpacket flow.
func TestReceive_HappyPath(t *testing.T) {
	payload := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	wire := buildWire(t, 40, 16, 0, uint32(len(payload)), payload)
	c := newTestCom(&fakeDrive{recv: wire}, 2048, 1024)
	resp, err := c.Receive(&Session{})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !bytes.Equal(resp, payload) {
		t.Fatalf("resp = %x, want %x", resp, payload)
	}
}

// TestReceive_TooLargeComPacket triggers the ErrTooLargeComPacket guard.
func TestReceive_TooLargeComPacket(t *testing.T) {
	wire := buildWire(t, 999_999, 0, 0, 0, nil)
	c := newTestCom(&fakeDrive{recv: wire}, 2048, 1024)
	_, err := c.Receive(&Session{})
	if !errors.Is(err, ErrTooLargeComPacket) {
		t.Fatalf("err = %v, want %v", err, ErrTooLargeComPacket)
	}
}

// TestReceive_TooLargePacket triggers the ErrTooLargePacket guard.
func TestReceive_TooLargePacket(t *testing.T) {
	wire := buildWire(t, 40, 999_999, 0, 0, nil)
	c := newTestCom(&fakeDrive{recv: wire}, 2048, 1024)
	_, err := c.Receive(&Session{})
	if !errors.Is(err, ErrTooLargePacket) {
		t.Fatalf("err = %v, want %v", err, ErrTooLargePacket)
	}
}

// TestReceive_NonDataSubpacketKind rejects non-data subpacket kinds with a
// descriptive error. Buffer-management subpackets are not implemented.
func TestReceive_NonDataSubpacketKind(t *testing.T) {
	wire := buildWire(t, 40, 16, 1, 4, []byte{1, 2, 3, 4})
	c := newTestCom(&fakeDrive{recv: wire}, 2048, 1024)
	_, err := c.Receive(&Session{})
	if err == nil || !strings.Contains(err.Error(), "only data subpackets") {
		t.Fatalf("err = %v, want substring %q", err, "only data subpackets")
	}
}

// TestReceive_EmptyPackets covers the three Length==0 early-return paths
// added by the fix for issue #186 (PR #187). Per TCG Storage Architecture
// Core Specification 2.01 §3.2.3.1 and §3.3.10.2.1, a ComPacket / Packet /
// SubPacket whose Length field is zero carries no payload and MUST NOT be
// parsed further.
func TestReceive_EmptyPackets(t *testing.T) {
	cases := []struct {
		name string
		wire []byte
	}{
		{
			// compkthdr.Length=0;
			name: "empty ComPacket ignores trailing garbage",
			wire: buildWire(t, 0, 12, 1, 0, nil),
		},
		{
			// compkthdr.Length=36 (non-zero, ≤ MaxComPacketSize) but
			// pkthdr.Length=0;
			name: "empty Packet ignores trailing garbage",
			wire: buildWire(t, 36, 0, 1, 0, nil),
		},
		{
			// All Lengths non-zero down to the subpacket, which is itself
			// empty.
			name: "empty SubPacket returns empty buffer",
			wire: buildWire(t, 36, 12, 0, 0, nil),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestCom(&fakeDrive{recv: tc.wire}, 2048, 1024)
			resp, err := c.Receive(&Session{})
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if len(resp) != 0 {
				t.Errorf("len(resp) = %d, want 0 (resp=%x)", len(resp), resp)
			}
		})
	}
}

// TestReceive_BeyondEnclosingUnit checks responses whose Packet or
// SubPacket announces more bytes than the unit that holds it. Receive
// panicked, or returned the bytes after the Packet, for a SubPacket that
// announced more data than its Packet held.
//
// Ref: Core Spec §3.2.3.3.1.6, §3.2.3.4.1.1.3 "Length".
func TestReceive_BeyondEnclosingUnit(t *testing.T) {
	cases := []struct {
		name string
		wire []byte
		want error
	}{
		{"SubPacket beyond its Packet", buildWire(t, 40, 16, 0, 100, []byte{1, 2, 3, 4}), io.ErrUnexpectedEOF},
		{"SubPacket beyond the buffer", buildWire(t, 40, 16, 0, 0xFFFFFFFF, []byte{1, 2, 3, 4}), io.ErrUnexpectedEOF},
		{"Packet beyond its ComPacket", buildWire(t, 30, 12, 0, 4, []byte{1, 2, 3, 4}), ErrTooLargePacket},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestCom(&fakeDrive{recv: tc.wire}, 2048, 1024)
			resp, err := c.Receive(&Session{})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Receive = % x, %v; want %v", resp, err, tc.want)
			}
		})
	}
}

// TestReceive_TruncatedHeaders exercises the error paths of the three
// headers by sizing MaxComPacketSize below the offset of each successive
// header. These HostProperties values are not realistic in production but
// the parser must still propagate the decoding error rather than panic.
//
// Sizes: comPacketHeader=20, packetHeader=24, subPacketHeader=12.
func TestReceive_TruncatedHeaders(t *testing.T) {
	cases := []struct {
		name string
		// wire shapes the prefix bytes that survive copy() into the
		// undersized buffer. Only the fields up to the truncation point
		// are observed by the parser.
		wire []byte
		// maxCom controls both buf length and the MaxComPacketSize guard.
		maxCom uint
	}{
		{
			name:   "truncated within comPacketHeader",
			wire:   nil, // first 10 bytes of buf are zero; parser fails before reading Length
			maxCom: 10,
		},
		{
			name:   "truncated within packetHeader",
			wire:   buildWire(t, 10, 0, 0, 0, nil), // compkthdr.Length=10 ≤ maxCom, non-zero
			maxCom: 25,
		},
		{
			name:   "truncated within subPacketHeader",
			wire:   buildWire(t, 30, 12, 0, 0, nil), // both upper Lengths non-zero, ≤ limits
			maxCom: 50,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestCom(&fakeDrive{recv: tc.wire}, tc.maxCom, 1024)
			_, err := c.Receive(&Session{})
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("err = %v, want io.ErrUnexpectedEOF", err)
			}
		})
	}
}
