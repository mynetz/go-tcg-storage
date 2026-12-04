// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package packet implements the ComPacket, Packet and SubPacket formats,
// which carry the data stream of TCG Storage between a host and a TPer.
//
// A ComPacket is the payload of one IF-SEND or IF-RECV command on security
// protocol 0x01. It belongs to a ComID and holds zero or more Packets. A
// Packet belongs to a session, which the TPer and host session numbers
// identify, and holds zero or more SubPackets. A Data SubPacket holds
// tokens of the data stream; a Credit Control SubPacket grants credit for
// flow control.
//
// Each type keeps its payload as bytes, so a receiver decodes one level at
// a time and decides what to do about an error at each level, as a TPer
// must. All fields are big-endian, as everywhere in TCG Storage. The
// package only encodes and decodes the formats: which ComIDs, sessions
// and sizes are valid is up to the host and the TPer.
//
// Ref: Core Spec §3.2.3 "ComPackets, Packets & Subpackets".
package packet

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// Sizes of the headers in bytes.
const (
	ComPacketHeaderSize = 20 // Ref: Core Spec §3.2.3.2, Table 17
	PacketHeaderSize    = 24 // Ref: Core Spec §3.2.3.3, Table 18
	SubPacketHeaderSize = 12 // Ref: Core Spec §3.2.3.4.1, Table 20; §3.2.3.4.2, Table 21
)

// ErrTooLong reports a payload that is too long for the 32-bit Length
// field of its header.
var ErrTooLong = errors.New("packet: payload too long for its Length field")

// Kind is the kind of a SubPacket.
//
// Ref: Core Spec §3.2.3.4, Table 19.
type Kind uint16

const (
	KindData          Kind = 0x0000 // Ref: Core Spec §3.2.3.4, Table 19 "Data"
	KindCreditControl Kind = 0x8001 // Ref: Core Spec §3.2.3.4, Table 19 "Credit Control"
)

// AckType tells what the Acknowledgement field of a Packet holds.
//
// Ref: Core Spec §3.2.3.3.1.4 "AckType".
type AckType uint16

const (
	AckTypeNone AckType = 0x0000 // Ref: Core Spec §3.2.3.3.1.4 c: no acknowledgement
	AckTypeACK  AckType = 0x0001 // Ref: Core Spec §3.2.3.3.1.4 a: acknowledgement (ACK)
	AckTypeNAK  AckType = 0x0002 // Ref: Core Spec §3.2.3.3.1.4 b: negative acknowledgement (NAK)
)

// ComPacket is the unit of communication that one IF-SEND or IF-RECV
// command transfers on security protocol 0x01:
//
//	Bytes   Field
//	0–3     Reserved
//	4–5     ComID
//	6–7     ComID Extension
//	8–11    OutstandingData
//	12–15   MinTransfer
//	16–19   Length
//	20–     Payload
//
// OutstandingData and MinTransfer are reserved in ComPackets from the host
// to the TPer (§3.2.3.2.1.4, §3.2.3.2.1.5).
//
// Ref: Core Spec §3.2.3.2, Table 17.
type ComPacket struct {
	ComID           uint16
	ComIDExtension  uint16
	OutstandingData uint32
	MinTransfer     uint32
	// Payload holds the encoded Packets; its length is the Length field.
	Payload []byte
}

// MarshalBinary encodes the ComPacket.
//
// Returns the header and the payload, with the reserved bytes set to zero
// and the Length field set to the length of the payload, or an error
// wrapping ErrTooLong if the payload does not fit the Length field.
func (c ComPacket) MarshalBinary() ([]byte, error) {
	n, err := length(len(c.Payload))
	if err != nil {
		return nil, err
	}
	b := make([]byte, ComPacketHeaderSize, ComPacketHeaderSize+len(c.Payload))
	binary.BigEndian.PutUint16(b[4:6], c.ComID)
	binary.BigEndian.PutUint16(b[6:8], c.ComIDExtension)
	binary.BigEndian.PutUint32(b[8:12], c.OutstandingData)
	binary.BigEndian.PutUint32(b[12:16], c.MinTransfer)
	binary.BigEndian.PutUint32(b[16:20], n)
	return append(b, c.Payload...), nil
}

// UnmarshalBinary decodes the ComPacket at the start of b.
//
// Parameters:
//   - b: the payload of an interface command. Bytes after the ComPacket,
//     such as the padding up to the transfer length, are ignored.
//
// Returns nil, or an error wrapping io.ErrUnexpectedEOF if b is shorter
// than the header or than the payload its Length field announces. The
// reserved bytes are ignored. Payload is a copy, so b may be reused.
func (c *ComPacket) UnmarshalBinary(b []byte) error {
	payload, err := unit(b, ComPacketHeaderSize, 16, "ComPacket")
	if err != nil {
		return err
	}
	*c = ComPacket{
		ComID:           binary.BigEndian.Uint16(b[4:6]),
		ComIDExtension:  binary.BigEndian.Uint16(b[6:8]),
		OutstandingData: binary.BigEndian.Uint32(b[8:12]),
		MinTransfer:     binary.BigEndian.Uint32(b[12:16]),
		Payload:         payload,
	}
	return nil
}

// Packets decodes the Packets in the payload of the ComPacket.
//
// Returns the Packets in order, or an error wrapping io.ErrUnexpectedEOF
// if the payload does not split into whole Packets.
func (c ComPacket) Packets() ([]Packet, error) {
	var ps []Packet
	for b := c.Payload; len(b) > 0; {
		var p Packet
		if err := p.UnmarshalBinary(b); err != nil {
			return nil, fmt.Errorf("packet %d: %w", len(ps), err)
		}
		ps = append(ps, p)
		b = b[PacketHeaderSize+len(p.Payload):]
	}
	return ps, nil
}

// Packet carries the data of one session in a ComPacket:
//
//	Bytes   Field
//	0–3     TPer Session Number (TSN)
//	4–7     Host Session Number (HSN)
//	8–11    SeqNumber
//	12–13   Reserved
//	14–15   AckType
//	16–19   Acknowledgement
//	20–23   Length
//	24–     Payload
//
// Ref: Core Spec §3.2.3.3, Table 18.
type Packet struct {
	TSN             uint32
	HSN             uint32
	SeqNumber       uint32
	AckType         AckType
	Acknowledgement uint32
	// Payload holds the encoded SubPackets, each with its pad; its length
	// is the Length field.
	Payload []byte
}

// MarshalBinary encodes the Packet.
//
// Returns the header and the payload, with the reserved bytes set to zero
// and the Length field set to the length of the payload, or an error
// wrapping ErrTooLong if the payload does not fit the Length field.
func (p Packet) MarshalBinary() ([]byte, error) {
	n, err := length(len(p.Payload))
	if err != nil {
		return nil, err
	}
	b := make([]byte, PacketHeaderSize, PacketHeaderSize+len(p.Payload))
	binary.BigEndian.PutUint32(b[0:4], p.TSN)
	binary.BigEndian.PutUint32(b[4:8], p.HSN)
	binary.BigEndian.PutUint32(b[8:12], p.SeqNumber)
	binary.BigEndian.PutUint16(b[14:16], uint16(p.AckType))
	binary.BigEndian.PutUint32(b[16:20], p.Acknowledgement)
	binary.BigEndian.PutUint32(b[20:24], n)
	return append(b, p.Payload...), nil
}

// UnmarshalBinary decodes the Packet at the start of b.
//
// Parameters:
//   - b: the Packet, usually from the payload of a ComPacket. Bytes after
//     the Packet, such as further Packets, are ignored.
//
// Returns nil, or an error wrapping io.ErrUnexpectedEOF if b is shorter
// than the header or than the payload its Length field announces. The
// reserved bytes are ignored. Payload is a copy, so b may be reused.
func (p *Packet) UnmarshalBinary(b []byte) error {
	payload, err := unit(b, PacketHeaderSize, 20, "Packet")
	if err != nil {
		return err
	}
	*p = Packet{
		TSN:             binary.BigEndian.Uint32(b[0:4]),
		HSN:             binary.BigEndian.Uint32(b[4:8]),
		SeqNumber:       binary.BigEndian.Uint32(b[8:12]),
		AckType:         AckType(binary.BigEndian.Uint16(b[14:16])),
		Acknowledgement: binary.BigEndian.Uint32(b[16:20]),
		Payload:         payload,
	}
	return nil
}

// SubPackets decodes the SubPackets in the payload of the Packet.
//
// Returns the SubPackets in order, or an error wrapping
// io.ErrUnexpectedEOF if the payload does not split into whole
// SubPackets, each followed by its pad.
//
// The pad aligns the SubPackets that follow to 4 bytes, and the Length of
// a Packet counts the pad of every SubPacket in it, including the last.
//
// Ref: Core Spec §3.2.3.4.1.2.2 "Pad".
func (p Packet) SubPackets() ([]SubPacket, error) {
	var ss []SubPacket
	for b := p.Payload; len(b) > 0; {
		var s SubPacket
		if err := s.UnmarshalBinary(b); err != nil {
			return nil, fmt.Errorf("subpacket %d: %w", len(ss), err)
		}
		n := SubPacketHeaderSize + len(s.Data) + pad(len(s.Data))
		if n > len(b) {
			return nil, fmt.Errorf("subpacket %d: pad of %d bytes is missing: %w", len(ss), pad(len(s.Data)), io.ErrUnexpectedEOF)
		}
		ss = append(ss, s)
		b = b[n:]
	}
	return ss, nil
}

// SubPacket carries a part of the data stream, or credit for flow
// control, in a Packet:
//
//	Bytes   Field
//	0–5     Reserved
//	6–7     Kind
//	8–11    Length
//	12–     Data, followed by zeros up to a multiple of 4 bytes
//
// The Length field counts the data without the pad. A Credit Control
// SubPacket always holds 4 bytes, the credit.
//
// Ref: Core Spec §3.2.3.4.1, Table 20; §3.2.3.4.2, Table 21.
type SubPacket struct {
	Kind Kind
	// Data holds the tokens of a Data SubPacket, or the credit of a
	// Credit Control SubPacket; its length is the Length field.
	Data []byte
}

// MarshalBinary encodes the SubPacket.
//
// Returns the header, the data and the pad, with the reserved bytes and
// the pad set to zero and the Length field set to the length of the data,
// or an error wrapping ErrTooLong if the data does not fit the Length
// field.
//
// Ref: Core Spec §3.2.3.4.1.2.2 "Pad".
func (s SubPacket) MarshalBinary() ([]byte, error) {
	n, err := length(len(s.Data))
	if err != nil {
		return nil, err
	}
	b := make([]byte, SubPacketHeaderSize, SubPacketHeaderSize+len(s.Data)+pad(len(s.Data)))
	binary.BigEndian.PutUint16(b[6:8], uint16(s.Kind))
	binary.BigEndian.PutUint32(b[8:12], n)
	b = append(b, s.Data...)
	return append(b, make([]byte, pad(len(s.Data)))...), nil
}

// UnmarshalBinary decodes the SubPacket at the start of b.
//
// Parameters:
//   - b: the SubPacket, usually from the payload of a Packet. Bytes after
//     its data, such as the pad and further SubPackets, are ignored.
//
// Returns nil, or an error wrapping io.ErrUnexpectedEOF if b is shorter
// than the header or than the data its Length field announces. The
// reserved bytes are ignored, and so is the pad, which the data does not
// need; SubPackets checks that it is there. Data is a copy, so b may be
// reused.
func (s *SubPacket) UnmarshalBinary(b []byte) error {
	data, err := unit(b, SubPacketHeaderSize, 8, "SubPacket")
	if err != nil {
		return err
	}
	*s = SubPacket{Kind: Kind(binary.BigEndian.Uint16(b[6:8])), Data: data}
	return nil
}

// unit returns the payload of the unit at the start of b: a header that
// holds the length of the payload, followed by the payload.
//
// Parameters:
//   - b: the unit and whatever follows it.
//   - hdr: the size of the header in bytes.
//   - off: the position of the 4-byte Length field in the header.
//   - name: the name of the unit, for errors.
//
// Returns a copy of the payload, or an error wrapping io.ErrUnexpectedEOF
// if b is shorter than the header or than the payload.
func unit(b []byte, hdr, off int, name string) ([]byte, error) {
	if len(b) < hdr {
		return nil, fmt.Errorf("%s header of %d bytes is truncated to %d: %w", name, hdr, len(b), io.ErrUnexpectedEOF)
	}
	n := uint64(binary.BigEndian.Uint32(b[off : off+4]))
	if n > uint64(len(b)-hdr) {
		return nil, fmt.Errorf("%s announces %d bytes of payload, but only %d follow: %w",
			name, n, len(b)-hdr, io.ErrUnexpectedEOF)
	}
	return bytes.Clone(b[hdr : hdr+int(n)]), nil
}

// length converts the length of a payload to its Length field.
//
// Parameters:
//   - n: the length in bytes.
//
// Returns the Length field, or an error wrapping ErrTooLong if n does
// not fit in 32 bits.
func length(n int) (uint32, error) {
	if uint64(n) > math.MaxUint32 {
		return 0, fmt.Errorf("%w: %d bytes", ErrTooLong, n)
	}
	return uint32(n), nil
}

// pad returns the number of pad bytes after the data of a SubPacket.
//
// Parameters:
//   - n: the length of the data in bytes.
//
// Returns (-n modulo 4), which aligns what follows to 4 bytes.
//
// Ref: Core Spec §3.2.3.4.1.2.2 "Pad".
func pad(n int) int {
	return (4 - n%4) % 4
}
