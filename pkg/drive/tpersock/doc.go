// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package tpersock implements the messages of the TPer socket protocol,
// which connects the front end of a storage device to an external TCG
// Storage TPer emulator, its back end, over a stream socket.
//
// The front end plays the storage controller. It receives the Security
// Send and Security Receive commands of the host (IF-SEND and IF-RECV),
// forwards the TCG Storage security protocols to the back end without
// interpreting them, and enforces the locking state that the back end
// reports. The back end implements the TCG Storage protocols and owns all
// TCG state. Front ends are emulated storage controllers, such as an
// emulated NVMe controller in QEMU, and host-side drives without media,
// such as the socket drive of package drive.
//
// This package implements version 1.0 of the protocol in part: the
// messages that connect a front end to a back end and forward commands.
// The messages that report resets, read the shadow MBR and report locking
// changes are reserved below, but not implemented yet.
//
// # Message format
//
// Every message is a 16-byte header followed by Size bytes of payload. All
// multi-byte fields of the header and of the payloads are little-endian.
// Security protocol data inside IF_SEND and IF_RECV is opaque and passed
// unchanged.
//
//	Offset  Size  Field
//	0       4     Type   message type
//	4       4     Flags  bit 0 REPLY, bit 1 EVENT; other bits reserved
//	8       4     ID     request identifier chosen by the front end
//	12      4     Size   number of payload bytes after the header
//
// A request sets neither flag. A reply sets REPLY and completes the
// request with the same ID. An event sets EVENT and was caused by the
// request with the same ID. A message with both flags set is a protocol
// error. Reserved fields are sent as zero and ignored on receipt. A Size
// larger than the negotiated maximum transfer plus 4096 bytes is a
// protocol error.
//
// # Ordering
//
// The protocol is strictly ordered and has a single outstanding request:
//
//   - The front end sends one request and does not send another until it
//     has received the reply.
//   - The back end may send any number of events with the request's ID
//     before the reply. It sends no events at any other time.
//   - The front end applies each event before it reads the next message,
//     and completes the command that caused a request only after it has
//     received the reply. A host therefore never observes a command
//     completion before the locking state that results from it is
//     enforced.
//
// # Message types
//
//	Code    Name          Direction  Purpose
//	0x0001  HELLO         request    version and feature negotiation
//	0x0002  IF_SEND       request    forward a Security Send command
//	0x0003  IF_RECV       request    forward a Security Receive command
//	0x0004  RESET         request    report a device reset
//	0x0005  MBR_READ      request    read data from the shadow MBR table
//	0x0101  SNAPSHOT      event      complete locking state
//	0x0102  RANGE_UPDATE  event      state of one range changed
//	0x0103  MBR_UPDATE    event      shadow MBR state changed
//	0x0104  ERASE         event      make a span of logical blocks unrecoverable
//
// A reply has the type of its request, and its payload starts with a
// 4-byte status. A reply has the payload layout of its request type
// whatever its status, so a receiver can decode every reply of a type the
// same way. A back end that does not implement a request type cannot know
// that layout; it replies with the status UNSUPPORTED alone.
//
// # Status codes
//
//	Value  Name                     Meaning
//	0      SUCCESS                  the request was processed
//	1      PROTOCOL_ERROR           the request was malformed
//	2      UNSUPPORTED              the message type, security protocol or reset type is not supported
//	3      INVALID                  a field of the request is invalid
//	4      INCOMPATIBLE             HELLO only: the version or features are not compatible
//	5      INTERNAL_ERROR           the back end failed to process the request
//	6      SYNC_VIOLATION           IF_SEND only: the command violates the synchronous protocol
//	7      INVALID_TRANSFER_LENGTH  IF_SEND only: the transfer length is invalid for the command
//
// For IF_SEND and IF_RECV, SUCCESS says nothing about the result of a TCG
// method, which travels inside the security protocol data. The other
// statuses of these replies stand for the TPer Error IDs that SIIS v1.20
// defines for every storage interface:
//
//	Status                   TPer Error ID
//	UNSUPPORTED              Invalid Security Protocol ID parameter
//	INVALID                  Other Invalid Command Parameter
//	INVALID_TRANSFER_LENGTH  Invalid Transfer Length parameter on IF-SEND
//	SYNC_VIOLATION           Synchronous Protocol Violation
//
// A front end reports them as SIIS defines for its interface (Tables 14,
// 18, 19, 25, 33, 37 and 44), so the back end needs to know nothing about
// the interface. Some interfaces report several of them alike, others
// tell all of them apart. An NVMe front end completes the forwarded
// command with Successful Completion for SUCCESS; with Invalid Field in
// Command for UNSUPPORTED, INVALID and INVALID_TRANSFER_LENGTH, and with
// Command Sequence Error for SYNC_VIOLATION, each with the Do Not Retry
// bit (Table 25); and with Internal Error for every other status.
//
// # Connection
//
// The front end sends HELLO first. The back end checks the version and
// the features, sends a SNAPSHOT event with its complete locking state,
// and then sends the HELLO reply. If the reply's status is not SUCCESS,
// the back end sends no SNAPSHOT and the front end closes the connection.
// A back end serves one front end at a time.
//
// # Security protocols
//
// The front end answers Security Receive commands on security protocol
// 0x00 itself and never forwards them. Every TCG Storage SSC requires
// IF-RECV on security protocols 0x00, 0x01 and 0x02 and IF-SEND on 0x01
// and 0x02 (Pyrite SSC v2.01 §3.3.2), so the supported security protocol
// list of the front end holds 0x00, 0x01 and 0x02, plus any protocols the
// front end implements itself. The front end forwards security protocols
// 0x01 and 0x02 with IF_SEND and IF_RECV. A back end that does not
// implement one of them answers UNSUPPORTED.
//
// # Versioning
//
// The major version changes when the protocol changes incompatibly. The
// minor version changes when message types, fields in reserved space or
// feature bits are added. A front end and a back end with the same major
// version interoperate; new behaviour is used only when both sides
// announce the corresponding feature.
package tpersock
