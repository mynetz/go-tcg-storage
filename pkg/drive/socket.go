// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package drive

import (
	"fmt"
	"net"
	"sync"

	"github.com/open-source-firmware/go-tcg-storage/pkg/drive/tpersock"
)

// socketMaxTransfer is the largest security protocol payload in bytes that
// a socket drive forwards in one IF-SEND or accepts in one IF-RECV.
//
// The drive announces it in HELLO, where it also bounds the size of the
// messages on the connection. It is well above the largest buffer that
// go-tcg-storage passes, a ComPacket of core.DefaultMaxComPacketSize
// (1 MiB).
const socketMaxTransfer = 16 << 20

// socketHello is the HELLO request of a socket drive.
//
// The drive has no media. It implements no enforcement features and no
// erase mechanisms, and its namespace has no logical blocks of 512 bytes.
// It accepts one range, because a TPer with a Locking SP reports at least
// the Global range, but has nothing to enforce it on.
var socketHello = tpersock.Hello{
	VersionMajor: tpersock.VersionMajor,
	VersionMinor: tpersock.VersionMinor,
	LBASize:      512,
	MaxRanges:    1,
	MaxTransfer:  socketMaxTransfer,
}

// The identity of a socket drive. A storage controller answers Identify
// from its own configuration, and the TPer socket protocol carries no
// identity of the back end, so the drive reports a fixed one: the
// transport as protocol and the kind of back end as model. The serial
// number is empty for every emulator; tools that hash passwords with the
// serial number as salt, as sedutil does, therefore hash them the same way
// on every run.
const (
	socketProtocol = "Socket"
	socketModel    = "TPer emulator"
)

// errSocketClosed reports a command on a socket drive after Close.
var errSocketClosed = fmt.Errorf("socket drive is closed: %w", net.ErrClosed)

// socketDrive is a drive that reaches a TPer emulator over a UNIX socket,
// with the TPer socket protocol of package tpersock.
//
// The drive plays the front end of the protocol for a host without media:
// it answers security protocol 0x00 itself, forwards security protocols
// 0x01 and 0x02, and enforces nothing. A protocol violation or a broken
// connection makes it unusable: from then on, commands on security
// protocols 0x01 and 0x02 fail with the same error, as a front end that
// has lost its back end fails closed.
//
// A socketDrive is safe for concurrent use. Commands are serialised,
// because the protocol has a single outstanding request.
type socketDrive struct {
	mu   sync.Mutex
	conn net.Conn
	// id is the ID of the latest request.
	id uint32
	// generation is the generation of the latest event.
	generation uint64
	// err is the error that made the drive unusable, or nil.
	err error
	// closed is set by Close.
	closed bool
}

// openSocket connects to a TPer emulator and opens the connection with
// HELLO.
//
// Parameters:
//   - path: the path of the emulator's UNIX socket.
//
// Returns the drive, or the first error: the error of connecting, a
// *tpersock.StatusError if the emulator rejects HELLO, or an error
// wrapping tpersock.ErrProtocol if its answer violates the protocol.
//
// A drive that cannot complete HELLO cannot forward commands, so it is
// not opened at all, as QEMU does not realize a controller whose back end
// fails the handshake.
func openSocket(path string) (*socketDrive, error) {
	conn, err := net.Dial("unix", path)
	if err != nil {
		return nil, err
	}
	d := &socketDrive{conn: conn}
	if err := d.hello(); err != nil {
		return nil, err
	}
	return d, nil
}

// hello sends HELLO and checks the reply against the request.
//
// Returns nil once the connection is open, or the error that made the
// drive unusable.
//
// The emulator must send exactly one SNAPSHOT before a successful reply,
// and the reply must stay within what the drive announced: the same major
// version, no feature or erase mechanism the drive did not offer, and no
// more ranges than it accepts. The drive keeps only the generation of the
// SNAPSHOT, because it enforces nothing.
func (d *socketDrive) hello() error {
	req, err := socketHello.MarshalBinary()
	if err != nil {
		return d.fail(err)
	}
	var snapshot *tpersock.Snapshot
	payload, err := d.roundTrip(tpersock.TypeHello, req, func(h tpersock.Header, p []byte) error {
		if h.Type != tpersock.TypeSnapshot || snapshot != nil {
			return fmt.Errorf("%w: %v event during HELLO", tpersock.ErrProtocol, h.Type)
		}
		snapshot = new(tpersock.Snapshot)
		if err := snapshot.UnmarshalBinary(p); err != nil {
			return err
		}
		d.generation = snapshot.Generation
		return nil
	})
	if err != nil {
		return err
	}

	var reply tpersock.HelloReply
	if err := reply.UnmarshalBinary(payload); err != nil {
		return d.fail(err)
	}
	switch {
	case reply.Status != tpersock.StatusSuccess:
		err = &tpersock.StatusError{Type: tpersock.TypeHello, Status: reply.Status}
	case snapshot == nil:
		err = fmt.Errorf("%w: HELLO reply without a SNAPSHOT", tpersock.ErrProtocol)
	case reply.VersionMajor != socketHello.VersionMajor:
		err = fmt.Errorf("%w: emulator speaks version %d.%d, not %d.x", tpersock.ErrProtocol,
			reply.VersionMajor, reply.VersionMinor, socketHello.VersionMajor)
	case reply.Features&^socketHello.Features != 0:
		err = fmt.Errorf("%w: emulator uses features %#x that were not offered", tpersock.ErrProtocol, reply.Features)
	case reply.EraseMechanisms&^socketHello.EraseMechanisms != 0:
		err = fmt.Errorf("%w: emulator uses erase mechanisms %#x that were not offered",
			tpersock.ErrProtocol, reply.EraseMechanisms)
	case reply.NumRanges > socketHello.MaxRanges:
		err = fmt.Errorf("%w: emulator reports %d ranges, more than %d", tpersock.ErrProtocol,
			reply.NumRanges, socketHello.MaxRanges)
	case uint64(len(snapshot.Ranges)) != uint64(reply.NumRanges):
		err = fmt.Errorf("%w: SNAPSHOT with %d ranges, HELLO reply with %d", tpersock.ErrProtocol,
			len(snapshot.Ranges), reply.NumRanges)
	}
	if err != nil {
		return d.fail(err)
	}
	return nil
}

// roundTrip sends one request and reads the messages up to its reply.
//
// Parameters:
//   - typ: the request type.
//   - req: the request payload.
//   - event: handles each event of the request; nil selects
//     checkEvent.
//
// Returns the payload of the reply, or the error that made the drive
// unusable: the error of the connection, the error of event, or an error
// wrapping tpersock.ErrProtocol for a message that does not belong to the
// request.
//
// The caller holds d.mu, or has the drive to itself while opening it.
func (d *socketDrive) roundTrip(typ tpersock.Type, req []byte, event func(tpersock.Header, []byte) error) ([]byte, error) {
	if d.err != nil {
		return nil, d.err
	}
	if event == nil {
		event = d.checkEvent
	}
	d.id++
	if err := tpersock.WriteMessage(d.conn, typ, 0, d.id, req); err != nil {
		return nil, d.fail(fmt.Errorf("sending %v to the TPer emulator: %w", typ, err))
	}
	for {
		h, p, err := tpersock.ReadMessage(d.conn, socketMaxTransfer)
		if err != nil {
			return nil, d.fail(fmt.Errorf("receiving the %v reply from the TPer emulator: %w", typ, err))
		}
		switch {
		case h.ID != d.id:
			err = fmt.Errorf("%w: %v message for request %d during request %d", tpersock.ErrProtocol, h.Type, h.ID, d.id)
		case h.Flags&tpersock.FlagEvent != 0:
			err = event(h, p)
		case h.Flags&tpersock.FlagReply != 0 && h.Type == typ:
			return p, nil
		default:
			err = fmt.Errorf("%w: %v message where the %v reply belongs", tpersock.ErrProtocol, h.Type, typ)
		}
		if err != nil {
			return nil, d.fail(err)
		}
	}
}

// checkEvent accepts an event that the drive need not apply.
//
// Parameters:
//   - h: the header of the event.
//   - p: the payload of the event.
//
// Returns nil if the event carries a larger generation than the event
// before it, or an error wrapping tpersock.ErrProtocol.
//
// The drive has no media, so it enforces nothing that an event reports.
// It only checks the ordering rule that every front end checks.
func (d *socketDrive) checkEvent(h tpersock.Header, p []byte) error {
	g, err := tpersock.Generation(p)
	if err != nil {
		return err
	}
	if g <= d.generation {
		return fmt.Errorf("%w: %v event with generation %d after %d", tpersock.ErrProtocol, h.Type, g, d.generation)
	}
	d.generation = g
	return nil
}

// fail makes the drive unusable after an error and closes the connection.
//
// Parameters:
//   - err: the error.
//
// Returns the error that commands return from now on: err, or the error
// of an earlier failure.
//
// After an error, the stream may be out of step with the emulator, so the
// drive gives up the connection instead of guessing where the next
// message starts.
func (d *socketDrive) fail(err error) error {
	if d.err == nil {
		d.err = err
		_ = d.conn.Close()
	}
	return d.err
}

// IFRecv runs one IF-RECV command.
//
// Parameters:
//   - proto: the security protocol.
//   - sps: the SP Specific field; the ComID for TCG protocols.
//   - data: the receive buffer; len(*data) is the allocation length.
//
// Returns nil once the response is in the buffer; ErrNotSupported if the
// drive or the emulator rejects the command; a *tpersock.StatusError if
// the emulator fails it otherwise; the error that made the drive
// unusable; or an error wrapping net.ErrClosed after Close.
//
// The drive answers security protocol 0x00 itself, even after it has lost
// the emulator, and forwards security protocols 0x01 and 0x02. An
// allocation length above the drive's maximum transfer is rejected, as an
// NVMe controller rejects a transfer beyond its maximum data transfer size
// with Invalid Field in Command. The response is copied into the array
// behind *data, and the rest of the buffer is zeroed, so that a short
// response reads as one the device padded with zeros (Core Spec
// §3.3.6.2).
func (d *socketDrive) IFRecv(proto SecurityProtocol, sps uint16, data *[]byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errSocketClosed
	}
	buf := *data
	var resp []byte
	var err error
	switch proto {
	case SecurityProtocolInformation:
		resp, err = socketProtocolInformation(sps)
	case SecurityProtocolTCGManagement, SecurityProtocolTCGTPer:
		resp, err = d.ifRecv(uint8(proto), sps, len(buf))
	default:
		return ErrNotSupported
	}
	if err != nil {
		return err
	}
	n := copy(buf, resp)
	clear(buf[n:])
	return nil
}

// ifRecv forwards an IF-RECV command to the emulator.
//
// Parameters:
//   - proto: the security protocol, 0x01 or 0x02.
//   - sps: the SP Specific field.
//   - allocLen: the allocation length in bytes.
//
// Returns the response, at most allocLen bytes long, or the error IFRecv
// returns for the command.
//
// The caller holds d.mu.
func (d *socketDrive) ifRecv(proto uint8, sps uint16, allocLen int) ([]byte, error) {
	if allocLen > socketMaxTransfer {
		return nil, ErrNotSupported
	}
	req, err := tpersock.IFRecv{Protocol: proto, SPSP: sps, AllocLength: uint32(allocLen)}.MarshalBinary()
	if err != nil {
		return nil, err
	}
	payload, err := d.roundTrip(tpersock.TypeIFRecv, req, nil)
	if err != nil {
		return nil, err
	}
	var reply tpersock.IFRecvReply
	if err := reply.UnmarshalBinary(payload); err != nil {
		return nil, d.fail(err)
	}
	if err := socketStatusError(tpersock.TypeIFRecv, reply.Status); err != nil {
		return nil, err
	}
	if len(reply.Data) > allocLen {
		return nil, d.fail(fmt.Errorf("%w: IF_RECV reply of %d bytes for an allocation length of %d",
			tpersock.ErrProtocol, len(reply.Data), allocLen))
	}
	return reply.Data, nil
}

// IFSend runs one IF-SEND command.
//
// Parameters:
//   - proto: the security protocol.
//   - sps: the SP Specific field; the ComID for TCG protocols.
//   - data: the payload; len(data) is the transfer length.
//
// Returns nil once the emulator has processed the command;
// ErrNotSupported if the drive or the emulator rejects it; a
// *tpersock.StatusError if the emulator fails it otherwise; the error
// that made the drive unusable; or an error wrapping net.ErrClosed after
// Close.
//
// The drive forwards security protocols 0x01 and 0x02 only: security
// protocol 0x00 has no IF-SEND (SIIS v1.20 §6.3.1, Table 23). A transfer
// above the drive's maximum transfer is rejected, as for IFRecv.
func (d *socketDrive) IFSend(proto SecurityProtocol, sps uint16, data []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errSocketClosed
	}
	if proto != SecurityProtocolTCGManagement && proto != SecurityProtocolTCGTPer {
		return ErrNotSupported
	}
	if len(data) > socketMaxTransfer {
		return ErrNotSupported
	}
	req, err := tpersock.IFSend{Protocol: uint8(proto), SPSP: sps, Data: data}.MarshalBinary()
	if err != nil {
		return err
	}
	payload, err := d.roundTrip(tpersock.TypeIFSend, req, nil)
	if err != nil {
		return err
	}
	var reply tpersock.StatusReply
	if err := reply.UnmarshalBinary(payload); err != nil {
		return d.fail(err)
	}
	return socketStatusError(tpersock.TypeIFSend, reply.Status)
}

// socketProtocolInformation answers an IF-RECV on security protocol 0x00,
// which a socket drive answers itself, as a storage controller does.
//
// Parameters:
//   - sps: the SP Specific field; 0x0000 asks for the supported security
//     protocol list.
//
// Returns the list, or ErrNotSupported for any other SP Specific value,
// such as the certificate data (0x0001), which the drive does not
// provide.
//
// The list holds 0x00, 0x01 and 0x02, which every TCG Storage SSC
// requires (Pyrite SSC v2.01 §3.3.2), whatever the emulator implements.
// The protocol carries no list from the emulator; an emulator that lacks
// one of these protocols answers its commands with UNSUPPORTED.
//
// Ref: SPC-4 §7.7.1.3, Table 512; SIIS v1.20 §6.6.2.
func socketProtocolInformation(sps uint16) ([]byte, error) {
	if sps != 0x0000 {
		return nil, ErrNotSupported
	}
	return EncodeSecurityProtocolList([]SecurityProtocol{
		SecurityProtocolInformation, SecurityProtocolTCGManagement, SecurityProtocolTCGTPer,
	})
}

// socketStatusError maps the status of an IF_SEND or IF_RECV reply to the
// error a drive returns.
//
// Parameters:
//   - typ: the type of the request.
//   - s: the status of the reply.
//
// Returns nil for SUCCESS; ErrNotSupported for UNSUPPORTED, INVALID and
// INVALID_TRANSFER_LENGTH, which an NVMe front end reports as Invalid
// Field in Command, as go-tcg-storage's NVMe driver does for a real drive;
// or a *tpersock.StatusError for any other status, including
// SYNC_VIOLATION, for which the NVMe driver returns an error of its own.
// ErrNotSupported is returned unwrapped, because callers compare it with
// ==.
func socketStatusError(typ tpersock.Type, s tpersock.Status) error {
	switch s {
	case tpersock.StatusSuccess:
		return nil
	case tpersock.StatusUnsupported, tpersock.StatusInvalid, tpersock.StatusInvalidTransferLength:
		return ErrNotSupported
	default:
		return &tpersock.StatusError{Type: typ, Status: s}
	}
}

// Identify returns the identity of the drive.
//
// Returns the fixed identity of a socket drive, or an error wrapping
// net.ErrClosed after Close.
func (d *socketDrive) Identify() (*Identity, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, errSocketClosed
	}
	return &Identity{Protocol: socketProtocol, Model: socketModel}, nil
}

// SerialNumber returns the serial number of the drive.
//
// Returns the empty serial number of a socket drive, or an error wrapping
// net.ErrClosed after Close.
func (d *socketDrive) SerialNumber() ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, errSocketClosed
	}
	return []byte{}, nil
}

// Close closes the connection to the emulator.
//
// Returns nil, the error of closing the connection, or an error wrapping
// net.ErrClosed if the drive is closed already.
//
// The emulator keeps the state of the drive: closing the connection is no
// reset. A drive that has failed has closed its connection already.
func (d *socketDrive) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errSocketClosed
	}
	d.closed = true
	if d.err != nil {
		return nil
	}
	d.err = errSocketClosed
	return d.conn.Close()
}
