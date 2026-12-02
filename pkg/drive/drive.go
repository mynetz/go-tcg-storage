// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style // license that can be found in the LICENSE file.

package drive

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
)

var (
	ErrNotSupported       = errors.New("operation is not supported")
	ErrDeviceNotSupported = errors.New("device is not supported")
)

type SecurityProtocol int

const (
	SecurityProtocolInformation   SecurityProtocol = 0
	SecurityProtocolTCGManagement SecurityProtocol = 1
	SecurityProtocolTCGTPer       SecurityProtocol = 2
)

type Identity struct {
	Protocol     string
	SerialNumber string
	Model        string
	Firmware     string
}

func (i *Identity) String() string {
	return fmt.Sprintf("Protocol=%s, Model=%s, Serial=%s, Firmware=%s",
		i.Protocol, i.Model, i.SerialNumber, i.Firmware)
}

type DriveIntf interface {
	SendReceive
	Identify
	Closer
}

// SendReceive runs the IF-SEND and IF-RECV commands of a drive. The
// interface carries them in its security protocol commands: SCSI SECURITY
// PROTOCOL OUT and IN, ATA TRUSTED SEND and RECEIVE, NVMe Security Send
// and Receive.
//
// Ref: Core Spec §3.3.1; SIIS v1.20 §4.3, §5.3, §6.3.
type SendReceive interface {
	// IFRecv runs one IF-RECV command.
	//
	// Parameters:
	//   - proto: the security protocol.
	//   - sps: the SP Specific field; the ComID for TCG protocols.
	//   - data: the receive buffer; len(*data) is the allocation length.
	//
	// Returns nil once the response is in the buffer, ErrNotSupported
	// if the drive rejects the command, e.g. for an unsupported
	// security protocol, or another error.
	//
	// Implementations write the response into the array that *data
	// refers to and never point *data at another array: callers such
	// as HandleComIDRequest keep reading the array they passed in.
	IFRecv(proto SecurityProtocol, sps uint16, data *[]byte) error
	// IFSend runs one IF-SEND command.
	//
	// Parameters:
	//   - proto: the security protocol.
	//   - sps: the SP Specific field; the ComID for TCG protocols.
	//   - data: the payload; len(data) is the transfer length.
	//
	// Returns nil once the drive accepted the payload, ErrNotSupported
	// if the drive rejects the command, or another error.
	IFSend(proto SecurityProtocol, sps uint16, data []byte) error
}

type Identify interface {
	Identify() (*Identity, error)
	SerialNumber() ([]byte, error)
}

type Closer interface {
	Close() error
}

// SecurityProtocols returns the security protocols the drive supports.
//
// Parameters:
//   - d: the drive to ask.
//
// Returns the protocols in the order the drive lists them, the error of
// the drive, or an error wrapping ErrInvalidSecurityProtocolList if the
// response cannot be parsed.
//
// Ref: SPC-4 §7.7.1.3, Table 512.
func SecurityProtocols(d DriveIntf) ([]SecurityProtocol, error) {
	raw := make([]byte, 2048)
	if err := d.IFRecv(SecurityProtocolInformation, 0, &raw); err != nil {
		return nil, err
	}
	return ParseSecurityProtocolList(raw)
}

// Returns the X.509 security certificate from the drive.
func Certificate(d DriveIntf) ([]*x509.Certificate, error) {
	raw := make([]byte, 4096)
	if err := d.IFRecv(SecurityProtocolInformation, 1, &raw); err != nil {
		return nil, err
	}
	buf := bytes.NewBuffer(raw)
	hdr := struct {
		_    uint16
		Size uint16
	}{}
	if err := binary.Read(buf, binary.BigEndian, &hdr); err != nil {
		return nil, fmt.Errorf("failed to parse certificate header: %v", err)
	}
	if hdr.Size == 0 {
		return nil, nil
	}
	crtdata := make([]byte, hdr.Size)
	if n, err := buf.Read(crtdata); n != int(hdr.Size) || err != nil {
		return nil, fmt.Errorf("failed to read certificate: error (%v) or underrun", err)
	}
	return x509.ParseCertificates(crtdata)
}
