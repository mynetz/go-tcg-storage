// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tpersock

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

// goldenIFSend is an IF_SEND request with a distinct value in every
// field, written field by field from the layout in the documentation of
// IFSend.
var goldenIFSend = []byte{
	0x01,       // Protocol: 0x01
	0xA5,       // NSSF
	0xFE, 0x07, // SPSP: ComID 0x07FE
	0x0D, 0x0C, 0x0B, 0x0A, // NSID: 0x0A0B0C0D
	0x04, 0x00, 0x00, 0x00, // length: 4
	0x00, 0x00, 0x00, 0x00, // reserved
	0xDE, 0xAD, 0xBE, 0xEF, // Data
}

// goldenIFSendValue is the request that goldenIFSend encodes.
var goldenIFSendValue = IFSend{
	Protocol: 0x01,
	NSSF:     0xA5,
	SPSP:     0x07FE,
	NSID:     0x0A0B0C0D,
	Data:     []byte{0xDE, 0xAD, 0xBE, 0xEF},
}

// goldenIFRecv is an IF_RECV request for Level 0 Discovery, written field
// by field from the layout in the documentation of IFRecv.
var goldenIFRecv = []byte{
	0x01,       // Protocol: 0x01
	0x5A,       // NSSF
	0x01, 0x00, // SPSP: ComID 0x0001
	0x01, 0x00, 0x00, 0x00, // NSID: 1
	0x00, 0x08, 0x00, 0x00, // AllocLength: 2048
	0x00, 0x00, 0x00, 0x00, // reserved
}

// goldenIFRecvValue is the request that goldenIFRecv encodes.
var goldenIFRecvValue = IFRecv{Protocol: 0x01, NSSF: 0x5A, SPSP: 0x0001, NSID: 1, AllocLength: 2048}

// goldenIFRecvReply is a successful IF_RECV reply with three data bytes,
// written field by field from the layout in the documentation of
// IFRecvReply.
var goldenIFRecvReply = []byte{
	0x00, 0x00, 0x00, 0x00, // Status: SUCCESS
	0x03, 0x00, 0x00, 0x00, // length: 3
	0x01, 0x02, 0x03, // Data
}

// goldenIFRecvReplyValue is the reply that goldenIFRecvReply encodes.
var goldenIFRecvReplyValue = IFRecvReply{Status: StatusSuccess, Data: []byte{0x01, 0x02, 0x03}}

// TestCommandGolden encodes and decodes the golden IF_SEND and IF_RECV
// payloads.
func TestCommandGolden(t *testing.T) {
	tests := []struct {
		name   string
		value  payload
		empty  payload
		golden []byte
	}{
		{name: "IF_SEND", value: &goldenIFSendValue, empty: new(IFSend), golden: goldenIFSend},
		{name: "IF_RECV", value: &goldenIFRecvValue, empty: new(IFRecv), golden: goldenIFRecv},
		{name: "IF_RECV reply", value: &goldenIFRecvReplyValue, empty: new(IFRecvReply), golden: goldenIFRecvReply},
		{
			// A failed IF_RECV keeps the layout and carries no data.
			name:   "IF_RECV reply UNSUPPORTED",
			value:  &IFRecvReply{Status: StatusUnsupported, Data: []byte{}},
			empty:  new(IFRecvReply),
			golden: []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.value.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary: %v", err)
			}
			if !bytes.Equal(got, tc.golden) {
				t.Errorf("MarshalBinary = % x, want % x", got, tc.golden)
			}
			if err := tc.empty.UnmarshalBinary(tc.golden); err != nil {
				t.Fatalf("UnmarshalBinary: %v", err)
			}
			if !reflect.DeepEqual(tc.empty, tc.value) {
				t.Errorf("UnmarshalBinary = %+v, want %+v", tc.empty, tc.value)
			}
		})
	}
}

// TestCommandReserved checks that the decoders ignore reserved bytes.
func TestCommandReserved(t *testing.T) {
	send := bytes.Clone(goldenIFSend)
	copy(send[12:16], []byte{0xFF, 0xFF, 0xFF, 0xFF})
	var s IFSend
	if err := s.UnmarshalBinary(send); err != nil || !reflect.DeepEqual(s, goldenIFSendValue) {
		t.Errorf("IFSend.UnmarshalBinary = %+v, %v, want %+v", s, err, goldenIFSendValue)
	}

	recv := bytes.Clone(goldenIFRecv)
	copy(recv[12:16], []byte{0xFF, 0xFF, 0xFF, 0xFF})
	var r IFRecv
	if err := r.UnmarshalBinary(recv); err != nil || r != goldenIFRecvValue {
		t.Errorf("IFRecv.UnmarshalBinary = %+v, %v, want %+v", r, err, goldenIFRecvValue)
	}
}

// TestCommandCopiesData checks that decoded data does not share memory
// with the payload, which the caller may reuse.
func TestCommandCopiesData(t *testing.T) {
	send := bytes.Clone(goldenIFSend)
	var s IFSend
	if err := s.UnmarshalBinary(send); err != nil {
		t.Fatalf("IFSend.UnmarshalBinary: %v", err)
	}
	reply := bytes.Clone(goldenIFRecvReply)
	var r IFRecvReply
	if err := r.UnmarshalBinary(reply); err != nil {
		t.Fatalf("IFRecvReply.UnmarshalBinary: %v", err)
	}
	clear(send)
	clear(reply)
	if !bytes.Equal(s.Data, goldenIFSendValue.Data) || !bytes.Equal(r.Data, goldenIFRecvReplyValue.Data) {
		t.Errorf("data changed with the payload: % x, % x", s.Data, r.Data)
	}
}

// TestCommandErrors covers IF_SEND and IF_RECV payloads that cannot be
// decoded.
func TestCommandErrors(t *testing.T) {
	longer := bytes.Clone(goldenIFSend)
	longer[8] = 5
	shorter := bytes.Clone(goldenIFRecvReply)
	shorter[4] = 2
	tests := []struct {
		name string
		p    payload
		b    []byte
	}{
		{name: "IF_SEND shorter than the fixed part", p: new(IFSend), b: goldenIFSend[:commandSize-1]},
		{name: "IF_SEND data cut short", p: new(IFSend), b: goldenIFSend[:len(goldenIFSend)-1]},
		{name: "IF_SEND length beyond the data", p: new(IFSend), b: longer},
		{name: "IF_RECV short", p: new(IFRecv), b: goldenIFRecv[:commandSize-1]},
		{name: "IF_RECV long", p: new(IFRecv), b: append(bytes.Clone(goldenIFRecv), 0)},
		{name: "IF_RECV reply shorter than the fixed part", p: new(IFRecvReply), b: goldenIFRecvReply[:ifRecvReplySize-1]},
		{name: "IF_RECV reply with the status alone", p: new(IFRecvReply), b: []byte{0x02, 0x00, 0x00, 0x00}},
		{name: "IF_RECV reply length within the data", p: new(IFRecvReply), b: shorter},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.p.UnmarshalBinary(tc.b); !errors.Is(err, ErrProtocol) {
				t.Errorf("UnmarshalBinary error = %v, want %v", err, ErrProtocol)
			}
		})
	}
}
