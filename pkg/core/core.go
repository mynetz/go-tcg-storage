// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Implements TCG Storage Architecture Core Specification TCG Specification Version 2.01

package core

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/comid"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// The following needs to be reworked and/or moved. Not sure where to yet.

type ComID int
type ComIDRequest [4]byte

const (
	ComIDInvalid     ComID = -1
	ComIDDiscoveryL0 ComID = 1
)

var (
	ComIDRequestVerifyComIDValid ComIDRequest = [4]byte{0x00, 0x00, 0x00, 0x01}
	ComIDRequestStackReset       ComIDRequest = [4]byte{0x00, 0x00, 0x00, 0x02}

	ErrNotSupported = errors.New("device does not support TCG Storage Core")
)

// Request an (extended) ComID.
func GetComID(d drive.DriveIntf) (ComID, error) {
	var comID [512]byte
	comIDs := comID[:]
	if err := d.IFRecv(drive.SecurityProtocolTCGTPer, 0, &comIDs); err != nil {
		return ComIDInvalid, err
	}

	c := binary.BigEndian.Uint16(comID[0:2])
	ce := binary.BigEndian.Uint16(comID[2:4])

	ret := ComID(uint32(c) + uint32(ce)<<16)

	ok, err := IsComIDValid(d, ret)
	if err != nil {
		return ComIDInvalid, err
	}
	if !ok {
		return ComIDInvalid, fmt.Errorf("failed to obtain valid ComID")
	}

	return ret, nil
}

// HandleComIDRequest sends a HANDLE_COMID_REQUEST and returns the data of
// the drive's response.
//
// Parameters:
//   - d: the drive.
//   - comID: the Extended ComID, with the ComID in the lower 16 bits and
//     its extension in the upper 16 bits, as GetComID returns it.
//   - req: the request code.
//
// Returns the data of the GET_COMID_RESPONSE, the error of the drive, or
// an error wrapping comid.ErrInvalidPayload if the response cannot be
// decoded, such as one that announces more data than it carries.
//
// Ref: Core Spec §3.3.4.7 "Communication Layer Commands".
func HandleComIDRequest(d drive.DriveIntf, comID ComID, req ComIDRequest) ([]byte, error) {
	resp, err := handleComIDRequest(d, comID, comid.RequestCode(binary.BigEndian.Uint32(req[:])))
	if err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// handleComIDRequest sends a HANDLE_COMID_REQUEST and reads the drive's
// response with GET_COMID_RESPONSE.
//
// Parameters:
//   - d: the drive.
//   - comID: the Extended ComID, with the ComID in the lower 16 bits and
//     its extension in the upper 16 bits.
//   - code: the request code.
//
// Returns the response, the error of the drive, or an error wrapping
// comid.ErrInvalidPayload if the response cannot be decoded.
//
// Both commands transfer 512 bytes; the request is padded with zeros, and
// the response is decoded with bounds checks, so a drive cannot make the
// host read beyond the buffer.
//
// Ref: Core Spec §3.3.4.7.1, Table 29; §3.3.4.7.2, Table 30.
func handleComIDRequest(d drive.DriveIntf, comID ComID, code comid.RequestCode) (comid.Response, error) {
	ext := comid.ExtendedComID{ComID: uint16(comID & 0xffff), Extension: uint16((comID & 0xffff0000) >> 16)}
	req, err := comid.Request{ExtendedComID: ext, Code: code}.MarshalBinary()
	if err != nil {
		return comid.Response{}, err
	}
	var buf [512]byte
	copy(buf[:], req)
	if err := d.IFSend(drive.SecurityProtocolTCGTPer, ext.ComID, buf[:]); err != nil {
		return comid.Response{}, err
	}

	buf = [512]byte{}
	bufs := buf[:]
	if err := d.IFRecv(drive.SecurityProtocolTCGTPer, ext.ComID, &bufs); err != nil {
		return comid.Response{}, err
	}
	var resp comid.Response
	if err := resp.UnmarshalBinary(buf[:]); err != nil {
		return comid.Response{}, err
	}
	return resp, nil
}

// IsComIDValid asks the drive whether an Extended ComID is active.
//
// Parameters:
//   - d: the drive.
//   - comID: the Extended ComID, with the ComID in the lower 16 bits and
//     its extension in the upper 16 bits.
//
// Returns true if VERIFY_COMID_VALID reports the Extended ComID as Issued
// or Associated, and false for any other state. Returns an error if the
// drive fails, if the response cannot be decoded, or if it carries no
// state, such as "No Response Available".
//
// Only the state is read, so drives whose responses carry less or more
// data than the Core Spec defines still answer.
//
// Ref: Core Spec §3.3.4.7.4, Tables 32 and 33.
func IsComIDValid(d drive.DriveIntf, comID ComID) (bool, error) {
	resp, err := handleComIDRequest(d, comID, comid.RequestVerifyComIDValid)
	if err != nil {
		return false, err
	}
	if len(resp.Data) < 4 {
		if resp.Code == comid.RequestNone {
			return false, fmt.Errorf("VERIFY_COMID_VALID: the drive has no response available")
		}
		return false, fmt.Errorf("VERIFY_COMID_VALID: the response carries %d data bytes and no state", len(resp.Data))
	}
	state := comid.State(binary.BigEndian.Uint32(resp.Data[0:4]))
	return state == comid.StateIssued || state == comid.StateAssociated, nil
}

// StackReset resets the synchronous protocol stack of a ComID.
//
// Parameters:
//   - d: the drive.
//   - comID: the Extended ComID, with the ComID in the lower 16 bits and
//     its extension in the upper 16 bits.
//
// Returns nil if the drive reports success, or an error if it reports
// failure, answers "Pending" or "No Response Available", or fails.
//
// Ref: Core Spec §3.3.4.7.5, Tables 35 to 37.
func StackReset(d drive.DriveIntf, comID ComID) error {
	resp, err := handleComIDRequest(d, comID, comid.RequestStackReset)
	if err != nil {
		return err
	}
	if len(resp.Data) < 4 {
		if resp.Code == comid.RequestNone {
			return fmt.Errorf("stack reset: the drive has no response available")
		}
		// TODO: Implement stack reset pending re-poll
		return fmt.Errorf("stack reset is probably Pending, which is not supported")
	}
	if comid.StackResetStatus(binary.BigEndian.Uint32(resp.Data[0:4])) != comid.StackResetSuccess {
		return fmt.Errorf("stack reset reported failure")
	}
	return nil
}

// FindComID checks data of Level0Discovery for the particular SSC and reads the standard ComID
// of requests a ComID if no standard is set.
func FindComID(d drive.DriveIntf, d0 *Level0Discovery) (ComID, ProtocolLevel, error) {
	proto := ProtocolLevelUnknown
	comID := ComIDInvalid
	if d0.OpalV2 != nil {
		comID = ComID(d0.OpalV2.BaseComID)
		proto = ProtocolLevelCore
	} else if d0.PyriteV1 != nil {
		comID = ComID(d0.PyriteV1.BaseComID)
		proto = ProtocolLevelCore
	} else if d0.PyriteV2 != nil {
		comID = ComID(d0.PyriteV2.BaseComID)
		proto = ProtocolLevelCore
	} else if d0.Enterprise != nil {
		comID = ComID(d0.Enterprise.BaseComID)
		proto = ProtocolLevelEnterprise
	} else if d0.RubyV1 != nil {
		comID = ComID(d0.RubyV1.BaseComID)
		proto = ProtocolLevelCore
	}

	autoComID, err := GetComID(d)
	if err == nil && autoComID > 0 {
		comID = autoComID
	}

	return comID, proto, nil
}
