// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package packet

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"math/bits"
	"reflect"
	"strings"
	"testing"
)

// unhex decodes a hex string with spaces, as the test vectors are written.
func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad test vector %q: %v", s, err)
	}
	return b
}

// The golden ComPacket, written by hand from Tables 17, 18 and 20: a
// ComPacket from a TPer with one Packet that holds a Data SubPacket of 5
// bytes and its pad of 3. Every field has a value of its own, so that
// swapped fields show.
const (
	goldenComPacketHeader = "" +
		"00 00 00 00" + // Reserved
		"07 FE" + // ComID
		"00 01" + // ComID Extension
		"00 00 00 10" + // OutstandingData
		"00 00 00 40" + // MinTransfer
		"00 00 00 2C" // Length: 24 + 20
	goldenPacketHeader = "" +
		"00 00 10 01" + // TSN
		"00 00 01 05" + // HSN
		"00 00 00 07" + // SeqNumber
		"00 00" + // Reserved
		"00 01" + // AckType: ACK
		"00 00 00 06" + // Acknowledgement
		"00 00 00 14" // Length: 12 + 5 + 3
	goldenSubPacket = "" +
		"00 00 00 00 00 00" + // Reserved
		"00 00" + // Kind: Data
		"00 00 00 05" + // Length: 5, without the pad
		"F8 A0 F0 F1 F9" + // Data
		"00 00 00" // Pad
	goldenData = "F8 A0 F0 F1 F9"
)

// goldenStructs returns the golden ComPacket, Packet and SubPacket as
// values.
func goldenStructs(t testing.TB) (ComPacket, Packet, SubPacket) {
	s := SubPacket{Kind: KindData, Data: unhex(t, goldenData)}
	p := Packet{
		TSN: 0x1001, HSN: 0x0105, SeqNumber: 7, AckType: AckTypeACK, Acknowledgement: 6,
		Payload: unhex(t, goldenSubPacket),
	}
	c := ComPacket{
		ComID: 0x07FE, ComIDExtension: 0x0001, OutstandingData: 0x10, MinTransfer: 0x40,
		Payload: unhex(t, goldenPacketHeader+goldenSubPacket),
	}
	return c, p, s
}

// TestMarshal encodes the golden ComPacket level by level.
//
// Ref: Core Spec §3.2.3.2, Table 17; §3.2.3.3, Table 18; §3.2.3.4.1,
// Table 20.
func TestMarshal(t *testing.T) {
	c, p, s := goldenStructs(t)
	tests := []struct {
		name string
		v    interface{ MarshalBinary() ([]byte, error) }
		want string
	}{
		{"SubPacket", s, goldenSubPacket},
		{"Packet", p, goldenPacketHeader + goldenSubPacket},
		{"ComPacket", c, goldenComPacketHeader + goldenPacketHeader + goldenSubPacket},
		{"Credit Control SubPacket", SubPacket{Kind: KindCreditControl, Data: unhex(t, "00 00 10 00")},
			"00 00 00 00 00 00 80 01 00 00 00 04 00 00 10 00"},
		{"empty ComPacket", ComPacket{ComID: 0x1000}, "00 00 00 00 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.v.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary error = %v", err)
			}
			if want := unhex(t, tc.want); !bytes.Equal(got, want) {
				t.Errorf("MarshalBinary =\n% x\nwant\n% x", got, want)
			}
		})
	}
}

// TestUnmarshal decodes the golden ComPacket level by level, from a buffer
// padded to 512 bytes as an IF-RECV returns it, and with its reserved
// bytes set, which a receiver ignores.
//
// Ref: Core Spec §3.2.3.2.1.1, §3.2.3.3.1.3, §3.2.3.4.1.1.1 "Reserved".
func TestUnmarshal(t *testing.T) {
	wantC, wantP, wantS := goldenStructs(t)
	clean := unhex(t, goldenComPacketHeader+goldenPacketHeader+goldenSubPacket)
	reserved := bytes.Clone(clean)
	copy(reserved[0:4], []byte{0xFF, 0xFF, 0xFF, 0xFF})
	copy(reserved[32:34], []byte{0xFF, 0xFF})
	copy(reserved[44:50], []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})
	for name, b := range map[string][]byte{"clean": clean, "reserved bytes set": reserved} {
		t.Run(name, func(t *testing.T) {
			buf := make([]byte, 512)
			copy(buf, b)
			var c ComPacket
			if err := c.UnmarshalBinary(buf); err != nil {
				t.Fatalf("ComPacket.UnmarshalBinary error = %v", err)
			}
			wantC.Payload = b[ComPacketHeaderSize:]
			if !reflect.DeepEqual(c, wantC) {
				t.Errorf("ComPacket = %+v, want %+v", c, wantC)
			}
			ps, err := c.Packets()
			if err != nil || len(ps) != 1 {
				t.Fatalf("Packets = %d packets, %v; want 1", len(ps), err)
			}
			wantP.Payload = b[ComPacketHeaderSize+PacketHeaderSize:]
			if !reflect.DeepEqual(ps[0], wantP) {
				t.Errorf("Packet = %+v, want %+v", ps[0], wantP)
			}
			ss, err := ps[0].SubPackets()
			if err != nil || len(ss) != 1 {
				t.Fatalf("SubPackets = %d subpackets, %v; want 1", len(ss), err)
			}
			if !reflect.DeepEqual(ss[0], wantS) {
				t.Errorf("SubPacket = %+v, want %+v", ss[0], wantS)
			}
		})
	}
}

// TestSubPackets splits a Packet that holds a Credit Control SubPacket and
// a Data SubPacket.
//
// Ref: Core Spec §3.2.3.4, Tables 19–21.
func TestSubPackets(t *testing.T) {
	p := Packet{Payload: unhex(t, "00 00 00 00 00 00 80 01 00 00 00 04 00 00 10 00"+goldenSubPacket)}
	got, err := p.SubPackets()
	if err != nil {
		t.Fatalf("SubPackets error = %v", err)
	}
	want := []SubPacket{
		{Kind: KindCreditControl, Data: unhex(t, "00 00 10 00")},
		{Kind: KindData, Data: unhex(t, goldenData)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SubPackets = %+v, want %+v", got, want)
	}
}

// TestEmpty decodes a ComPacket without Packets, as a TPer returns it when
// it has no response, and a Packet without SubPackets.
//
// Ref: Core Spec §3.2.3.1; §3.3.10.2.1, Table 45.
func TestEmpty(t *testing.T) {
	var c ComPacket
	if err := c.UnmarshalBinary(make([]byte, 512)); err != nil {
		t.Fatalf("ComPacket.UnmarshalBinary error = %v", err)
	}
	if ps, err := c.Packets(); err != nil || len(ps) != 0 {
		t.Errorf("Packets = %+v, %v; want none", ps, err)
	}
	var p Packet
	if err := p.UnmarshalBinary(make([]byte, PacketHeaderSize)); err != nil {
		t.Fatalf("Packet.UnmarshalBinary error = %v", err)
	}
	if ss, err := p.SubPackets(); err != nil || len(ss) != 0 {
		t.Errorf("SubPackets = %+v, %v; want none", ss, err)
	}
}

// TestUnmarshalTruncated checks that every level reports a unit that does
// not fit in what holds it, wrapping io.ErrUnexpectedEOF.
//
// Ref: Core Spec §3.2.3.2.1.6, §3.2.3.3.1.6, §3.2.3.4.1.1.3 "Length";
// §3.2.3.4.1.2.2 "Pad".
func TestUnmarshalTruncated(t *testing.T) {
	golden := unhex(t, goldenComPacketHeader+goldenPacketHeader+goldenSubPacket)
	tests := []struct {
		name string
		err  func() error
	}{
		{"ComPacket header", func() error {
			var c ComPacket
			return c.UnmarshalBinary(golden[:ComPacketHeaderSize-1])
		}},
		{"ComPacket payload", func() error {
			var c ComPacket
			return c.UnmarshalBinary(golden[:len(golden)-1])
		}},
		{"Packet header", func() error {
			return (ComPacket{Payload: golden[ComPacketHeaderSize : ComPacketHeaderSize+PacketHeaderSize-1]}).packetsErr()
		}},
		{"Packet payload", func() error {
			return (ComPacket{Payload: golden[ComPacketHeaderSize : len(golden)-1]}).packetsErr()
		}},
		{"Packet after a Packet", func() error {
			return (ComPacket{Payload: append(bytes.Clone(golden[ComPacketHeaderSize:]), 0x00)}).packetsErr()
		}},
		{"SubPacket header", func() error {
			return (Packet{Payload: unhex(t, goldenSubPacket)[:SubPacketHeaderSize-1]}).subPacketsErr()
		}},
		{"SubPacket data", func() error {
			return (Packet{Payload: unhex(t, goldenSubPacket)[:SubPacketHeaderSize+4]}).subPacketsErr()
		}},
		{"SubPacket pad", func() error {
			return (Packet{Payload: unhex(t, goldenSubPacket)[:SubPacketHeaderSize+5]}).subPacketsErr()
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.err(); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("error = %v, want %v", err, io.ErrUnexpectedEOF)
			}
		})
	}
}

// packetsErr returns the error of Packets.
func (c ComPacket) packetsErr() error {
	_, err := c.Packets()
	return err
}

// subPacketsErr returns the error of SubPackets.
func (p Packet) subPacketsErr() error {
	_, err := p.SubPackets()
	return err
}

// TestUnmarshalWithoutPad decodes a SubPacket whose pad is missing at the
// end of the buffer: its data are complete without it.
func TestUnmarshalWithoutPad(t *testing.T) {
	var s SubPacket
	if err := s.UnmarshalBinary(unhex(t, goldenSubPacket)[:SubPacketHeaderSize+5]); err != nil {
		t.Fatalf("UnmarshalBinary error = %v", err)
	}
	if want := unhex(t, goldenData); s.Kind != KindData || !bytes.Equal(s.Data, want) {
		t.Errorf("SubPacket = %+v, want data % x", s, want)
	}
}

// TestUnmarshalCopy checks that payloads do not alias the buffer, so the
// caller may reuse it.
func TestUnmarshalCopy(t *testing.T) {
	b := unhex(t, goldenSubPacket)
	var s SubPacket
	if err := s.UnmarshalBinary(b); err != nil {
		t.Fatalf("UnmarshalBinary error = %v", err)
	}
	b[SubPacketHeaderSize] = 0x00
	if want := unhex(t, goldenData); !bytes.Equal(s.Data, want) {
		t.Errorf("Data = % x after the buffer changed, want % x", s.Data, want)
	}
}

// TestTooLong checks the Length fields of 32 bits.
func TestTooLong(t *testing.T) {
	if bits.UintSize < 64 {
		t.Skip("int has 32 bits")
	}
	n := uint64(math.MaxUint32)
	if _, err := length(int(n)); err != nil {
		t.Errorf("length(%d) error = %v", n, err)
	}
	n++
	if _, err := length(int(n)); !errors.Is(err, ErrTooLong) {
		t.Errorf("length(%d) error = %v, want %v", n, err, ErrTooLong)
	}
}

// FuzzUnmarshal decodes arbitrary bytes as a ComPacket, its Packets and
// their SubPackets. Decoding must not panic. What decodes must encode to
// the same bytes, except for the reserved bytes and the pad, which
// receivers ignore.
func FuzzUnmarshal(f *testing.F) {
	f.Add(unhex(f, goldenComPacketHeader+goldenPacketHeader+goldenSubPacket))
	f.Add(make([]byte, ComPacketHeaderSize))
	f.Add(unhex(f, "00 00 00 00 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 30"+goldenPacketHeader+goldenSubPacket))
	f.Fuzz(func(t *testing.T, data []byte) {
		var c ComPacket
		if err := c.UnmarshalBinary(data); err != nil {
			return
		}
		enc, err := c.MarshalBinary()
		if err != nil || !bytes.Equal(enc[4:], data[4:len(enc)]) {
			t.Fatalf("ComPacket % x encodes to % x, %v", data[:len(enc)], enc, err)
		}
		ps, err := c.Packets()
		if err != nil {
			return
		}
		for _, p := range ps {
			enc, err := p.MarshalBinary()
			if err != nil {
				t.Fatalf("Packet %+v: MarshalBinary error = %v", p, err)
			}
			var back Packet
			if err := back.UnmarshalBinary(enc); err != nil || !reflect.DeepEqual(back, p) {
				t.Fatalf("Packet %+v decodes back to %+v, %v", p, back, err)
			}
			ss, err := p.SubPackets()
			if err != nil {
				continue
			}
			for _, s := range ss {
				enc, err := s.MarshalBinary()
				if err != nil || len(enc)%4 != 0 {
					t.Fatalf("SubPacket %+v encodes to % x, %v", s, enc, err)
				}
				var back SubPacket
				if err := back.UnmarshalBinary(enc); err != nil || !reflect.DeepEqual(back, s) {
					t.Fatalf("SubPacket %+v decodes back to %+v, %v", s, back, err)
				}
			}
		}
	})
}
