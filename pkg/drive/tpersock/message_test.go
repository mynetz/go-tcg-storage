// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tpersock

import (
	"bytes"
	"encoding"
	"errors"
	"io"
	"reflect"
	"testing"
)

// goldenHeader is the header of a SNAPSHOT event with ID 0x04030201 and 72
// payload bytes, written field by field from the header layout in the
// package documentation.
var goldenHeader = []byte{
	0x01, 0x01, 0x00, 0x00, // Type: SNAPSHOT (0x0101)
	0x02, 0x00, 0x00, 0x00, // Flags: EVENT
	0x01, 0x02, 0x03, 0x04, // ID: 0x04030201
	0x48, 0x00, 0x00, 0x00, // Size: 72
}

// goldenHeaderValue is the header that goldenHeader encodes.
var goldenHeaderValue = Header{Type: TypeSnapshot, Flags: FlagEvent, ID: 0x04030201, Size: 72}

// TestHeaderGolden encodes and decodes the golden header.
func TestHeaderGolden(t *testing.T) {
	got, err := goldenHeaderValue.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if !bytes.Equal(got, goldenHeader) {
		t.Errorf("MarshalBinary = % x, want % x", got, goldenHeader)
	}
	var h Header
	if err := h.UnmarshalBinary(goldenHeader); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	if h != goldenHeaderValue {
		t.Errorf("UnmarshalBinary = %+v, want %+v", h, goldenHeaderValue)
	}
}

// TestHeaderReservedFlags checks that a header with reserved flag bits set
// decodes, and that the bits are kept for the caller to ignore.
func TestHeaderReservedFlags(t *testing.T) {
	b := bytes.Clone(goldenHeader)
	b[7] = 0x80
	var h Header
	if err := h.UnmarshalBinary(b); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	if want := FlagEvent | 0x80000000; h.Flags != want {
		t.Errorf("Flags = %#x, want %#x", h.Flags, want)
	}
}

// TestHeaderErrors covers headers that cannot be decoded.
func TestHeaderErrors(t *testing.T) {
	both := bytes.Clone(goldenHeader)
	both[4] = byte(FlagReply | FlagEvent)
	tests := []struct {
		name string
		b    []byte
	}{
		{name: "short", b: goldenHeader[:HeaderSize-1]},
		{name: "long", b: append(bytes.Clone(goldenHeader), 0)},
		{name: "reply and event", b: both},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var h Header
			if err := h.UnmarshalBinary(tc.b); !errors.Is(err, ErrProtocol) {
				t.Errorf("UnmarshalBinary error = %v, want %v", err, ErrProtocol)
			}
		})
	}
}

// writeCounter is an io.Writer that records what is written to it and
// counts the Write calls.
type writeCounter struct {
	bytes.Buffer
	writes int
}

func (w *writeCounter) Write(p []byte) (int, error) {
	w.writes++
	return w.Buffer.Write(p)
}

// TestWriteMessage writes a message and expects the golden header and the
// payload in a single Write.
func TestWriteMessage(t *testing.T) {
	payload := bytes.Repeat([]byte{0xA5}, 72)
	var w writeCounter
	if err := WriteMessage(&w, TypeSnapshot, FlagEvent, 0x04030201, payload); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
	if want := append(bytes.Clone(goldenHeader), payload...); !bytes.Equal(w.Bytes(), want) {
		t.Errorf("WriteMessage wrote % x, want % x", w.Bytes(), want)
	}
	if w.writes != 1 {
		t.Errorf("WriteMessage made %d writes, want 1", w.writes)
	}
}

// TestReadMessage reads two messages from a stream, then the end of the
// stream.
func TestReadMessage(t *testing.T) {
	var stream bytes.Buffer
	if err := WriteMessage(&stream, TypeIFSend, 0, 7, []byte("abc")); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
	if err := WriteMessage(&stream, TypeIFSend, FlagReply, 7, nil); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}

	h, payload, err := ReadMessage(&stream, 0)
	if err != nil {
		t.Fatalf("first ReadMessage: %v", err)
	}
	if want := (Header{Type: TypeIFSend, ID: 7, Size: 3}); h != want || string(payload) != "abc" {
		t.Errorf("first ReadMessage = %+v, %q, want %+v, %q", h, payload, want, "abc")
	}
	h, payload, err = ReadMessage(&stream, 0)
	if err != nil {
		t.Fatalf("second ReadMessage: %v", err)
	}
	if want := (Header{Type: TypeIFSend, Flags: FlagReply, ID: 7}); h != want || len(payload) != 0 {
		t.Errorf("second ReadMessage = %+v, % x, want %+v and no payload", h, payload, want)
	}
	if _, _, err := ReadMessage(&stream, 0); err != io.EOF {
		t.Errorf("ReadMessage at the end = %v, want %v", err, io.EOF)
	}
}

// header returns an encoded header with the given flags and size.
func header(flags Flags, size uint32) []byte {
	return appendHeader(nil, Header{Type: TypeIFSend, Flags: flags, ID: 1, Size: size})
}

// TestReadMessageSizeLimit checks the size limit of the protocol: the
// negotiated maximum transfer plus 4096 bytes.
func TestReadMessageSizeLimit(t *testing.T) {
	tests := []struct {
		name        string
		maxTransfer uint32
		size        uint32
		want        error
	}{
		{name: "before HELLO, at the limit", maxTransfer: 0, size: 4096},
		{name: "before HELLO, beyond the limit", maxTransfer: 0, size: 4097, want: ErrProtocol},
		{name: "at the limit", maxTransfer: 8192, size: 8192 + 4096},
		{name: "beyond the limit", maxTransfer: 8192, size: 8192 + 4097, want: ErrProtocol},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stream := append(header(0, tc.size), make([]byte, tc.size)...)
			_, payload, err := ReadMessage(bytes.NewReader(stream), tc.maxTransfer)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ReadMessage error = %v, want %v", err, tc.want)
			}
			if err == nil && uint32(len(payload)) != tc.size {
				t.Errorf("ReadMessage read %d payload bytes, want %d", len(payload), tc.size)
			}
		})
	}
}

// TestReadMessageErrors covers streams that end early or carry an invalid
// header.
func TestReadMessageErrors(t *testing.T) {
	tests := []struct {
		name        string
		stream      []byte
		maxTransfer uint32
		want        error
	}{
		{name: "header cut short", stream: header(0, 0)[:5], want: io.ErrUnexpectedEOF},
		{name: "payload cut short", stream: append(header(0, 4), 1, 2), want: io.ErrUnexpectedEOF},
		// The largest Size a header can announce, with nothing behind it:
		// the reader must fail without allocating 4 GiB first.
		{name: "huge payload cut short", stream: header(0, 0xFFFFFFFF), maxTransfer: 0xFFFFFFFF, want: io.ErrUnexpectedEOF},
		{name: "reply and event", stream: header(FlagReply|FlagEvent, 0), want: ErrProtocol},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ReadMessage(bytes.NewReader(tc.stream), tc.maxTransfer); !errors.Is(err, tc.want) {
				t.Errorf("ReadMessage error = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestStatusReplyGolden encodes and decodes a reply that holds the status
// INCOMPATIBLE alone.
func TestStatusReplyGolden(t *testing.T) {
	golden := []byte{0x04, 0x00, 0x00, 0x00} // Status: INCOMPATIBLE
	got, err := StatusReply{Status: StatusIncompatible}.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if !bytes.Equal(got, golden) {
		t.Errorf("MarshalBinary = % x, want % x", got, golden)
	}
	var r StatusReply
	if err := r.UnmarshalBinary(golden); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	if r.Status != StatusIncompatible {
		t.Errorf("Status = %v, want %v", r.Status, StatusIncompatible)
	}
}

// TestStatusReplyErrors covers status replies of the wrong length.
func TestStatusReplyErrors(t *testing.T) {
	for _, b := range [][]byte{nil, {0, 0, 0}, {0, 0, 0, 0, 0}} {
		var r StatusReply
		if err := r.UnmarshalBinary(b); !errors.Is(err, ErrProtocol) {
			t.Errorf("UnmarshalBinary(% x) error = %v, want %v", b, err, ErrProtocol)
		}
	}
}

// TestStrings checks the names of types and statuses, which logs and
// errors show.
func TestStrings(t *testing.T) {
	tests := []struct {
		got  string
		want string
	}{
		{TypeHello.String(), "HELLO"},
		{TypeIFSend.String(), "IF_SEND"},
		{TypeIFRecv.String(), "IF_RECV"},
		{TypeSnapshot.String(), "SNAPSHOT"},
		{Type(0x0004).String(), "type 0x0004"},
		{StatusSuccess.String(), "SUCCESS"},
		{StatusProtocolError.String(), "PROTOCOL_ERROR"},
		{StatusUnsupported.String(), "UNSUPPORTED"},
		{StatusInvalid.String(), "INVALID"},
		{StatusIncompatible.String(), "INCOMPATIBLE"},
		{StatusInternalError.String(), "INTERNAL_ERROR"},
		{StatusSyncViolation.String(), "SYNC_VIOLATION"},
		{StatusInvalidTransferLength.String(), "INVALID_TRANSFER_LENGTH"},
		{Status(8).String(), "status 8"},
		{(&StatusError{Type: TypeIFRecv, Status: StatusInternalError}).Error(),
			"TPer socket: IF_RECV request failed with status INTERNAL_ERROR"},
	}
	for _, tc := range tests {
		if tc.got != tc.want {
			t.Errorf("got %q, want %q", tc.got, tc.want)
		}
	}
}

// FuzzReadMessage checks that ReadMessage never panics, keeps to the size
// limit, and consumes exactly the bytes that WriteMessage produces for the
// message it returns.
func FuzzReadMessage(f *testing.F) {
	f.Add(append(bytes.Clone(goldenHeader), make([]byte, 72)...), uint32(0))
	f.Add(header(0, 0xFFFFFFFF), uint32(0xFFFFFFFF))
	f.Add(header(FlagReply|FlagEvent, 0), uint32(0))
	f.Fuzz(func(t *testing.T, stream []byte, maxTransfer uint32) {
		h, payload, err := ReadMessage(bytes.NewReader(stream), maxTransfer)
		if err != nil {
			return
		}
		if uint64(len(payload)) != uint64(h.Size) || uint64(h.Size) > uint64(maxTransfer)+sizeAllowance {
			t.Fatalf("ReadMessage returned %d payload bytes for Size %d and maximum transfer %d",
				len(payload), h.Size, maxTransfer)
		}
		var w bytes.Buffer
		if err := WriteMessage(&w, h.Type, h.Flags, h.ID, payload); err != nil {
			t.Fatalf("WriteMessage: %v", err)
		}
		if !bytes.HasPrefix(stream, w.Bytes()) {
			t.Errorf("WriteMessage = % x, want a prefix of % x", w.Bytes(), stream)
		}
	})
}

// payload is a message payload that encodes and decodes itself.
type payload interface {
	encoding.BinaryMarshaler
	encoding.BinaryUnmarshaler
}

// payloadTypes returns a new, empty value of every payload type, for
// FuzzPayloads.
func payloadTypes() []payload {
	return []payload{
		new(StatusReply),
		new(Hello),
		new(HelloReply),
		new(IFSend),
		new(IFRecv),
		new(IFRecvReply),
		new(Snapshot),
	}
}

// FuzzPayloads decodes arbitrary bytes as every payload type, and reads
// the generation of an event from them. A decoder must never panic, and
// whatever it accepts must encode to the same number of bytes and decode
// to the same value again; reserved fields may change to zero.
func FuzzPayloads(f *testing.F) {
	f.Add([]byte{0x04, 0x00, 0x00, 0x00})
	f.Add([]byte{})
	f.Add(goldenHello)
	f.Add(goldenHelloReply)
	f.Add(goldenIFSend)
	f.Add(goldenIFRecv)
	f.Add(goldenIFRecvReply)
	f.Add(goldenSnapshot)
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, err := Generation(b); (err == nil) != (len(b) >= generationSize) {
			t.Errorf("Generation of %d bytes: error = %v", len(b), err)
		}
		for i, p := range payloadTypes() {
			if err := p.UnmarshalBinary(b); err != nil {
				continue
			}
			enc, err := p.MarshalBinary()
			if err != nil {
				t.Fatalf("%T.MarshalBinary: %v", p, err)
			}
			if len(enc) != len(b) {
				t.Errorf("%T encodes %d decoded bytes into %d", p, len(b), len(enc))
			}
			again := payloadTypes()[i]
			if err := again.UnmarshalBinary(enc); err != nil {
				t.Fatalf("%T.UnmarshalBinary of its own encoding: %v", p, err)
			}
			if !reflect.DeepEqual(again, p) {
				t.Errorf("%T round trip = %+v, want %+v", p, again, p)
			}
		}
	})
}
