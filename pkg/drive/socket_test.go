// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package drive

import (
	"bytes"
	"encoding"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/drive/tpersock"
)

// message is a message that a fake emulator sends.
type message struct {
	typ     tpersock.Type
	flags   tpersock.Flags
	id      uint32
	payload []byte
	// hangUp closes the connection instead of sending a message.
	hangUp bool
}

// handler answers one request of a fake emulator with the messages to
// send.
type handler func(t *testing.T, req tpersock.Header, payload []byte) []message

// fakeEmulator is a back end of the TPer socket protocol for tests. It
// serves one connection and records the requests it receives.
type fakeEmulator struct {
	mu       sync.Mutex
	requests []tpersock.Header
	payloads [][]byte
}

// received returns the requests the fake emulator has received so far.
//
// Returns the headers and the payloads of the requests, in order.
func (f *fakeEmulator) received() ([]tpersock.Header, [][]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]tpersock.Header(nil), f.requests...), append([][]byte(nil), f.payloads...)
}

// startFake starts a fake emulator on a new UNIX socket.
//
// Parameters:
//   - t: the test; the emulator stops when it ends.
//   - h: answers each request.
//
// Returns the path of the socket and the emulator.
//
// The socket lives in a directory of its own with a short name, because
// the path of a UNIX socket is limited to about 100 bytes.
func startFake(t *testing.T, h handler) (string, *fakeEmulator) {
	t.Helper()
	dir, err := os.MkdirTemp("", "tper")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	path := filepath.Join(dir, "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	f := &fakeEmulator{}
	var conn net.Conn
	var connMu sync.Mutex
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		connMu.Lock()
		conn = c
		connMu.Unlock()
		defer func() { _ = c.Close() }()
		for {
			req, p, err := tpersock.ReadMessage(c, socketMaxTransfer)
			if err != nil {
				return
			}
			f.mu.Lock()
			f.requests = append(f.requests, req)
			f.payloads = append(f.payloads, p)
			f.mu.Unlock()
			for _, m := range h(t, req, p) {
				if m.hangUp {
					return
				}
				if err := tpersock.WriteMessage(c, m.typ, m.flags, m.id, m.payload); err != nil {
					return
				}
			}
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		connMu.Lock()
		if conn != nil {
			_ = conn.Close()
		}
		connMu.Unlock()
		<-done
		_ = os.RemoveAll(dir)
	})
	return path, f
}

// encode encodes a payload for a fake emulator.
//
// Parameters:
//   - t: the test, failed if p cannot be encoded.
//   - p: the payload.
//
// Returns the encoded payload.
func encode(t *testing.T, p encoding.BinaryMarshaler) []byte {
	b, err := p.MarshalBinary()
	if err != nil {
		t.Errorf("encoding %T: %v", p, err)
	}
	return b
}

// replyTo returns the reply to req with the given payload.
func replyTo(req tpersock.Header, payload []byte) message {
	return message{typ: req.Type, flags: tpersock.FlagReply, id: req.ID, payload: payload}
}

// eventOf returns an event of req with the given type and payload.
func eventOf(req tpersock.Header, typ tpersock.Type, payload []byte) message {
	return message{typ: typ, flags: tpersock.FlagEvent, id: req.ID, payload: payload}
}

// pyriteHelloReply is the HELLO reply of a Pyrite SSC 2.01 emulator that
// uses no features.
var pyriteHelloReply = tpersock.HelloReply{
	VersionMajor: tpersock.VersionMajor,
	VersionMinor: tpersock.VersionMinor,
	SSC:          0x0303,
	NumRanges:    1,
}

// pyriteSnapshot is a SNAPSHOT with generation 1 and an unlocked Global
// range.
var pyriteSnapshot = tpersock.Snapshot{Generation: 1, Ranges: []tpersock.Range{{Index: 0}}}

// helloOK answers HELLO as an emulator does: SNAPSHOT, then the reply.
func helloOK(t *testing.T, req tpersock.Header) []message {
	return []message{
		eventOf(req, tpersock.TypeSnapshot, encode(t, pyriteSnapshot)),
		replyTo(req, encode(t, pyriteHelloReply)),
	}
}

// emulator returns a handler that answers HELLO with helloOK and the
// commands with the given function.
//
// Parameters:
//   - command: answers IF_SEND and IF_RECV requests.
//
// Returns the handler.
func emulator(command handler) handler {
	return func(t *testing.T, req tpersock.Header, p []byte) []message {
		if req.Type == tpersock.TypeHello {
			return helloOK(t, req)
		}
		return command(t, req, p)
	}
}

// answer returns a command handler that answers IF_SEND with status and
// IF_RECV with status and data.
func answer(status tpersock.Status, data []byte) handler {
	return func(t *testing.T, req tpersock.Header, _ []byte) []message {
		if req.Type == tpersock.TypeIFRecv {
			return []message{replyTo(req, encode(t, tpersock.IFRecvReply{Status: status, Data: data}))}
		}
		return []message{replyTo(req, encode(t, tpersock.StatusReply{Status: status}))}
	}
}

// openFake opens a drive on a fake emulator through Open.
//
// Parameters:
//   - t: the test; the drive is closed when it ends.
//   - h: answers each request of the drive.
//
// Returns the drive and the emulator.
func openFake(t *testing.T, h handler) (DriveIntf, *fakeEmulator) {
	t.Helper()
	path, f := startFake(t, h)
	d, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d, f
}

// TestOpenSocket opens a drive on a UNIX socket and checks the HELLO
// request it sends: version 1.0, no features, no erase mechanisms, and
// room for the Global range.
func TestOpenSocket(t *testing.T) {
	d, f := openFake(t, emulator(answer(tpersock.StatusSuccess, nil)))
	if _, ok := d.(*socketDrive); !ok {
		t.Fatalf("Open returned a %T, want a *socketDrive", d)
	}
	reqs, payloads := f.received()
	if len(reqs) != 1 || reqs[0].Type != tpersock.TypeHello {
		t.Fatalf("emulator received %+v, want one HELLO", reqs)
	}
	var hello tpersock.Hello
	if err := hello.UnmarshalBinary(payloads[0]); err != nil {
		t.Fatalf("HELLO payload: %v", err)
	}
	want := tpersock.Hello{VersionMajor: 1, LBASize: 512, MaxRanges: 1, MaxTransfer: 16 << 20}
	if hello != want {
		t.Errorf("HELLO = %+v, want %+v", hello, want)
	}

	id, err := d.Identify()
	if err != nil {
		t.Fatalf("Identify: %v", err)
	}
	if want := (Identity{Protocol: "Socket", Model: "TPer emulator"}); *id != want {
		t.Errorf("Identify = %+v, want %+v", *id, want)
	}
	if sn, err := d.SerialNumber(); err != nil || len(sn) != 0 {
		t.Errorf("SerialNumber = %q, %v, want an empty serial number", sn, err)
	}
}

// TestSocketSecurityProtocols checks that the drive answers security
// protocol 0x00 itself, with the protocols every SSC requires.
//
// Ref: Pyrite SSC v2.01 §3.3.2; SPC-4 §7.7.1.3, Table 512.
func TestSocketSecurityProtocols(t *testing.T) {
	d, f := openFake(t, emulator(answer(tpersock.StatusSuccess, nil)))
	got, err := SecurityProtocols(d)
	if err != nil {
		t.Fatalf("SecurityProtocols: %v", err)
	}
	want := []SecurityProtocol{SecurityProtocolInformation, SecurityProtocolTCGManagement, SecurityProtocolTCGTPer}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SecurityProtocols = %v, want %v", got, want)
	}
	if reqs, _ := f.received(); len(reqs) != 1 {
		t.Errorf("emulator received %+v, want HELLO only", reqs)
	}
}

// TestSocketIFRecv forwards an IF-RECV and checks that the response lands
// in the caller's array, padded with zeros.
func TestSocketIFRecv(t *testing.T) {
	d, f := openFake(t, emulator(answer(tpersock.StatusSuccess, []byte{1, 2, 3})))
	buf := bytes.Repeat([]byte{0xFF}, 512)
	data := buf
	if err := d.IFRecv(SecurityProtocolTCGManagement, 0x0001, &data); err != nil {
		t.Fatalf("IFRecv: %v", err)
	}
	if len(data) != len(buf) || &data[0] != &buf[0] {
		t.Fatal("IFRecv replaced the buffer")
	}
	if want := append([]byte{1, 2, 3}, make([]byte, 509)...); !bytes.Equal(buf, want) {
		t.Errorf("buffer = % x, want the response and zeros", buf)
	}

	reqs, payloads := f.received()
	if len(reqs) != 2 || reqs[1].Type != tpersock.TypeIFRecv {
		t.Fatalf("emulator received %+v, want HELLO and IF_RECV", reqs)
	}
	var req tpersock.IFRecv
	if err := req.UnmarshalBinary(payloads[1]); err != nil {
		t.Fatalf("IF_RECV payload: %v", err)
	}
	if want := (tpersock.IFRecv{Protocol: 0x01, SPSP: 0x0001, AllocLength: 512}); req != want {
		t.Errorf("IF_RECV = %+v, want %+v", req, want)
	}
}

// TestSocketIFSend forwards an IF-SEND and checks the request.
func TestSocketIFSend(t *testing.T) {
	d, f := openFake(t, emulator(answer(tpersock.StatusSuccess, nil)))
	if err := d.IFSend(SecurityProtocolTCGTPer, 0x0004, []byte{0xAA}); err != nil {
		t.Fatalf("IFSend: %v", err)
	}
	reqs, payloads := f.received()
	if len(reqs) != 2 || reqs[1].Type != tpersock.TypeIFSend {
		t.Fatalf("emulator received %+v, want HELLO and IF_SEND", reqs)
	}
	var req tpersock.IFSend
	if err := req.UnmarshalBinary(payloads[1]); err != nil {
		t.Fatalf("IF_SEND payload: %v", err)
	}
	if want := (tpersock.IFSend{Protocol: 0x02, SPSP: 0x0004, Data: []byte{0xAA}}); !reflect.DeepEqual(req, want) {
		t.Errorf("IF_SEND = %+v, want %+v", req, want)
	}
}

// TestSocketStatuses checks how the statuses of failed commands surface,
// and that the drive stays usable after them.
func TestSocketStatuses(t *testing.T) {
	tests := []struct {
		status tpersock.Status
		want   error
	}{
		{status: tpersock.StatusUnsupported, want: ErrNotSupported},
		{status: tpersock.StatusInvalid, want: ErrNotSupported},
		{status: tpersock.StatusInvalidTransferLength, want: ErrNotSupported},
		{status: tpersock.StatusProtocolError, want: &tpersock.StatusError{Status: tpersock.StatusProtocolError}},
		{status: tpersock.StatusInternalError, want: &tpersock.StatusError{Status: tpersock.StatusInternalError}},
		{status: tpersock.StatusSyncViolation, want: &tpersock.StatusError{Status: tpersock.StatusSyncViolation}},
	}
	for _, tc := range tests {
		t.Run(tc.status.String(), func(t *testing.T) {
			d, _ := openFake(t, emulator(answer(tc.status, nil)))
			check := func(typ tpersock.Type, err error) {
				t.Helper()
				if want, ok := tc.want.(*tpersock.StatusError); ok {
					var se *tpersock.StatusError
					if !errors.As(err, &se) || se.Type != typ || se.Status != want.Status {
						t.Errorf("%v error = %v, want a %v status error", typ, err, want.Status)
					}
					return
				}
				if err != tc.want {
					t.Errorf("%v error = %v, want %v", typ, err, tc.want)
				}
			}
			check(tpersock.TypeIFSend, d.IFSend(SecurityProtocolTCGManagement, 0x1000, []byte{0}))
			data := make([]byte, 64)
			check(tpersock.TypeIFRecv, d.IFRecv(SecurityProtocolTCGManagement, 0x1000, &data))
			check(tpersock.TypeIFSend, d.IFSend(SecurityProtocolTCGManagement, 0x1000, []byte{0}))
		})
	}
}

// TestSocketRejectsLocally checks the commands that the drive rejects
// without asking the emulator.
func TestSocketRejectsLocally(t *testing.T) {
	d, f := openFake(t, emulator(answer(tpersock.StatusSuccess, nil)))
	big := make([]byte, socketMaxTransfer+1)
	small := make([]byte, 16)
	calls := map[string]error{
		// Security protocol 0x00 has no IF-SEND (SIIS v1.20 §6.3.1, Table 23).
		"IF-SEND, protocol 0x00":       d.IFSend(SecurityProtocolInformation, 0x0000, small),
		"IF-RECV, certificate data":    d.IFRecv(SecurityProtocolInformation, 0x0001, &small),
		"IF-SEND, protocol 0xEE":       d.IFSend(0xEE, 0x0000, small),
		"IF-RECV, protocol 0xEE":       d.IFRecv(0xEE, 0x0000, &small),
		"IF-RECV, negative protocol":   d.IFRecv(-1, 0x0000, &small),
		"IF-SEND, beyond the transfer": d.IFSend(SecurityProtocolTCGManagement, 0x1000, big),
		"IF-RECV, beyond the transfer": d.IFRecv(SecurityProtocolTCGManagement, 0x1000, &big),
		"IF-RECV, protocol above 0xFF": d.IFRecv(0x101, 0x0000, &small),
		"IF-SEND, protocol 0x101":      d.IFSend(0x101, 0x0000, small),
	}
	for name, err := range calls {
		if err != ErrNotSupported {
			t.Errorf("%s: error = %v, want %v", name, err, ErrNotSupported)
		}
	}
	if reqs, _ := f.received(); len(reqs) != 1 {
		t.Errorf("emulator received %+v, want HELLO only", reqs)
	}
}

// TestSocketHelloFailures covers emulators that reject HELLO or answer it
// against the protocol. Open must fail and close the connection.
func TestSocketHelloFailures(t *testing.T) {
	answerHello := func(f func(t *testing.T, req tpersock.Header) []message) handler {
		return func(t *testing.T, req tpersock.Header, _ []byte) []message { return f(t, req) }
	}
	withReply := func(r tpersock.HelloReply) handler {
		return answerHello(func(t *testing.T, req tpersock.Header) []message {
			return []message{eventOf(req, tpersock.TypeSnapshot, encode(t, pyriteSnapshot)), replyTo(req, encode(t, r))}
		})
	}
	modified := func(f func(*tpersock.HelloReply)) handler {
		r := pyriteHelloReply
		f(&r)
		return withReply(r)
	}
	tests := []struct {
		name string
		h    handler
		want error
	}{
		{
			name: "INCOMPATIBLE",
			h: answerHello(func(t *testing.T, req tpersock.Header) []message {
				return []message{replyTo(req, encode(t, tpersock.HelloReply{Status: tpersock.StatusIncompatible}))}
			}),
			want: &tpersock.StatusError{},
		},
		{
			name: "no SNAPSHOT",
			h: answerHello(func(t *testing.T, req tpersock.Header) []message {
				return []message{replyTo(req, encode(t, pyriteHelloReply))}
			}),
			want: tpersock.ErrProtocol,
		},
		{
			name: "two SNAPSHOTs",
			h: answerHello(func(t *testing.T, req tpersock.Header) []message {
				return append([]message{eventOf(req, tpersock.TypeSnapshot, encode(t, pyriteSnapshot))}, helloOK(t, req)...)
			}),
			want: tpersock.ErrProtocol,
		},
		{
			name: "other event",
			h: answerHello(func(t *testing.T, req tpersock.Header) []message {
				return append([]message{eventOf(req, 0x0102, make([]byte, 32))}, helloOK(t, req)...)
			}),
			want: tpersock.ErrProtocol,
		},
		{name: "major version 2", h: modified(func(r *tpersock.HelloReply) { r.VersionMajor = 2 }), want: tpersock.ErrProtocol},
		{name: "feature not offered", h: modified(func(r *tpersock.HelloReply) { r.Features = 1 }), want: tpersock.ErrProtocol},
		{name: "erase mechanism not offered", h: modified(func(r *tpersock.HelloReply) { r.EraseMechanisms = 1 }), want: tpersock.ErrProtocol},
		{name: "two ranges", h: modified(func(r *tpersock.HelloReply) { r.NumRanges = 2 }), want: tpersock.ErrProtocol},
		{name: "SNAPSHOT disagrees", h: modified(func(r *tpersock.HelloReply) { r.NumRanges = 0 }), want: tpersock.ErrProtocol},
		{
			name: "reply with another ID",
			h: answerHello(func(t *testing.T, req tpersock.Header) []message {
				m := helloOK(t, req)
				m[1].id++
				return m
			}),
			want: tpersock.ErrProtocol,
		},
		{
			name: "reply of another type",
			h: answerHello(func(t *testing.T, req tpersock.Header) []message {
				m := helloOK(t, req)
				m[1].typ = tpersock.TypeIFRecv
				return m
			}),
			want: tpersock.ErrProtocol,
		},
		{
			name: "reply cut short",
			h: answerHello(func(t *testing.T, req tpersock.Header) []message {
				m := helloOK(t, req)
				m[1].payload = m[1].payload[:4]
				return m
			}),
			want: tpersock.ErrProtocol,
		},
		{
			name: "connection closed",
			h: answerHello(func(*testing.T, tpersock.Header) []message {
				return []message{{hangUp: true}}
			}),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path, _ := startFake(t, tc.h)
			d, err := Open(path)
			if err == nil {
				_ = d.Close()
				t.Fatal("Open succeeded")
			}
			var se *tpersock.StatusError
			switch {
			case tc.want == nil:
			case errors.As(tc.want, &se):
				if !errors.As(err, &se) || se.Status != tpersock.StatusIncompatible {
					t.Errorf("Open error = %v, want an INCOMPATIBLE status error", err)
				}
			case !errors.Is(err, tc.want):
				t.Errorf("Open error = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestSocketEvents checks that the drive accepts the events of a command
// while their generation increases, and fails closed when it does not.
func TestSocketEvents(t *testing.T) {
	generation := func(g uint64) []byte {
		return append([]byte{byte(g), 0, 0, 0, 0, 0, 0, 0}, make([]byte, 24)...)
	}
	next := uint64(2)
	d, _ := openFake(t, emulator(func(t *testing.T, req tpersock.Header, p []byte) []message {
		m := []message{
			eventOf(req, 0x0102, generation(next)),
			replyTo(req, encode(t, tpersock.StatusReply{})),
		}
		next--
		return m
	}))
	if err := d.IFSend(SecurityProtocolTCGManagement, 0x1000, []byte{0}); err != nil {
		t.Fatalf("IFSend with generation 2: %v", err)
	}
	if err := d.IFSend(SecurityProtocolTCGManagement, 0x1000, []byte{0}); !errors.Is(err, tpersock.ErrProtocol) {
		t.Errorf("IFSend with generation 1 after 2: error = %v, want %v", err, tpersock.ErrProtocol)
	}
}

// TestSocketFailsClosed checks that a protocol violation makes the drive
// unusable for the TCG protocols, while it still answers security
// protocol 0x00 itself.
func TestSocketFailsClosed(t *testing.T) {
	// The emulator returns more data than the allocation length allows.
	d, _ := openFake(t, emulator(answer(tpersock.StatusSuccess, make([]byte, 65))))
	data := make([]byte, 64)
	err := d.IFRecv(SecurityProtocolTCGManagement, 0x0001, &data)
	if !errors.Is(err, tpersock.ErrProtocol) {
		t.Fatalf("IFRecv error = %v, want %v", err, tpersock.ErrProtocol)
	}
	if again := d.IFSend(SecurityProtocolTCGManagement, 0x0001, nil); again != err {
		t.Errorf("IFSend after the failure: error = %v, want %v", again, err)
	}
	if _, perr := SecurityProtocols(d); perr != nil {
		t.Errorf("SecurityProtocols after the failure: %v", perr)
	}
	if cerr := d.Close(); cerr != nil {
		t.Errorf("Close after the failure: %v", cerr)
	}
}

// TestSocketClose checks that every call fails after Close.
func TestSocketClose(t *testing.T) {
	d, _ := openFake(t, emulator(answer(tpersock.StatusSuccess, nil)))
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	data := make([]byte, 64)
	calls := map[string]error{
		"Close":           d.Close(),
		"IFSend":          d.IFSend(SecurityProtocolTCGManagement, 0x0001, nil),
		"IFRecv":          d.IFRecv(SecurityProtocolTCGManagement, 0x0001, &data),
		"IFRecv protocol": d.IFRecv(SecurityProtocolInformation, 0x0000, &data),
	}
	_, calls["Identify"] = d.Identify()
	_, calls["SerialNumber"] = d.SerialNumber()
	for name, err := range calls {
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("%s after Close: error = %v, want %v", name, err, net.ErrClosed)
		}
	}
}
