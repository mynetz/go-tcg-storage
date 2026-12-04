// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Implements TCG Storage Core packetization for communication

package core

import (
	"errors"
	"fmt"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/packet"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

var (
	ErrTooLargeComPacket = errors.New("encountered a too large ComPacket")
	ErrTooLargePacket    = errors.New("encountered a too large Packet")
)

// NOTE: This is almost io.ReadWriter, but not quite - I couldn't figure out
// a good interface use that wouldn't result in a lot of extra copying.
type CommunicationIntf interface {
	Send(ses *Session, data []byte) error
	Receive(ses *Session) ([]byte, error)
}

type plainCom struct {
	d  drive.DriveIntf
	hp HostProperties
	tp TPerProperties
}

// Low-level communication used to send/receive packets to a TPer or SP.
//
// Implements Subpacket-Packet-ComPacket packet format.
func NewPlainCommunication(d drive.DriveIntf, hp HostProperties, tp TPerProperties) *plainCom {
	return &plainCom{d, hp, tp}
}

func (c *plainCom) Send(ses *Session, data []byte) error {
	// From "3.3.10.3 Synchronous Communications Restrictions"
	// > Methods SHALL NOT span ComPackets. In the case where an incomplete method is
	// > submitted, if the TPer is able to identify the associated session, then that session SHALL
	// Maybe add a "fragment" flag to reject too large Sends when synchronous?
	// TODO: Implement fragmentation

	subpkt, err := packet.SubPacket{Kind: packet.KindData, Data: data}.MarshalBinary()
	if err != nil {
		return err
	}

	seq := uint32(ses.SeqLastXmit + 1)
	if !c.tp.SequenceNumbers || !c.hp.SequenceNumbers {
		seq = 0
	}
	pkt, err := packet.Packet{
		TSN:       uint32(ses.TSN),
		HSN:       uint32(ses.HSN),
		SeqNumber: seq,
		AckType:   packet.AckTypeNone, /* TODO */
		Payload:   subpkt,
	}.MarshalBinary()
	if err != nil {
		return err
	}

	compkt, err := packet.ComPacket{
		ComID:          uint16(ses.ComID & 0xffff),
		ComIDExtension: uint16((ses.ComID & 0xffff0000) >> 16),
		Payload:        pkt,
	}.MarshalBinary()
	if err != nil {
		return err
	}
	if uint(len(compkt)) > c.tp.MaxComPacketSize {
		return ErrTooLargeComPacket
	}
	if c.tp.SequenceNumbers && c.hp.SequenceNumbers {
		ses.SeqLastXmit += 1
	}
	// Extend buffer to be aligned to 512 byte pages which some drives like
	compkt = append(compkt, make([]byte, 512-(len(compkt)%512))...)
	return c.d.IFSend(drive.SecurityProtocolTCGManagement, uint16(ses.ComID), compkt)
}

// Receive reads the response on the session's ComID and returns the data
// of its first SubPacket.
//
// Parameters:
//   - ses: the session; its ComID selects the response.
//
// Returns the data, empty if the ComPacket, its first Packet or that
// Packet's first SubPacket is empty, which is how a TPer answers while it
// has no response (Core Spec §3.3.10.2.1, Table 45). Returns the error of
// the drive; ErrTooLargeComPacket if the ComPacket does not fit in the
// host's MaxComPacketSize; ErrTooLargePacket if the first Packet does not
// fit in the ComPacket or in the host's MaxPacketSize; an error wrapping
// io.ErrUnexpectedEOF if a header or the SubPacket's data is cut off; or
// an error if the SubPacket is not a Data SubPacket.
//
// Each level is decoded within the one that holds it, so lengths that a
// drive gets wrong cannot make the host read beyond the response. Bytes
// after the first Packet and SubPacket are not read.
//
// Ref: Core Spec §3.2.3 "ComPackets, Packets & Subpackets".
func (c *plainCom) Receive(ses *Session) ([]byte, error) {
	buf := make([]byte, c.hp.MaxComPacketSize)
	if err := c.d.IFRecv(drive.SecurityProtocolTCGManagement, uint16(ses.ComID), &buf); err != nil {
		return nil, err
	}
	var compkt packet.ComPacket
	if err := compkt.UnmarshalBinary(buf); err != nil {
		if len(buf) >= packet.ComPacketHeaderSize {
			// The header is complete, so its Length runs beyond the
			// buffer, which holds MaxComPacketSize bytes.
			return nil, fmt.Errorf("%w: %w", ErrTooLargeComPacket, err)
		}
		return nil, err
	}
	// TODO: Handle OutstandingData and MinTransfer (if needed, haven't checked)
	if len(compkt.Payload) == 0 {
		return []byte{}, nil
	}
	var pkt packet.Packet
	if err := pkt.UnmarshalBinary(compkt.Payload); err != nil {
		if len(compkt.Payload) >= packet.PacketHeaderSize {
			// The header is complete, so its Length runs beyond the
			// ComPacket.
			return nil, fmt.Errorf("%w: %w", ErrTooLargePacket, err)
		}
		return nil, err
	}
	if uint(len(pkt.Payload)) > c.hp.MaxPacketSize {
		return nil, ErrTooLargePacket
	}
	if len(pkt.Payload) == 0 {
		return []byte{}, nil
	}
	// TODO: Handle SeqNumber
	// TODO: Handle AckType
	var subpkt packet.SubPacket
	if err := subpkt.UnmarshalBinary(pkt.Payload); err != nil {
		return nil, err
	}
	// TODO: Implement buffer management
	if subpkt.Kind != packet.KindData {
		return nil, fmt.Errorf("only data subpackets are implemented")
	}
	if len(subpkt.Data) == 0 {
		return []byte{}, nil
	}
	return subpkt.Data, nil
}
