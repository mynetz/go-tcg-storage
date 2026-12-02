// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package drive

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
)

// securityProtocolListHeaderSize is the size of the header in front of the
// supported security protocol list: six reserved bytes and the list
// length.
//
// Ref: SPC-4 §7.7.1.3, Table 512.
const securityProtocolListHeaderSize = 8

// ErrInvalidSecurityProtocolList reports a supported security protocol
// list that cannot be encoded or parsed.
var ErrInvalidSecurityProtocolList = errors.New("invalid supported security protocol list")

// EncodeSecurityProtocolList encodes the supported security protocol list,
// the response to security protocol 0x00 with SP Specific 0x0000.
//
// Parameters:
//   - protos: the supported security protocols, in any order. The list
//     must contain SecurityProtocolInformation (0x00), which every device
//     with security protocol commands supports.
//
// Returns the encoded list without pad bytes, or an error wrapping
// ErrInvalidSecurityProtocolList if a protocol is outside 0x00 to 0xFF,
// appears twice, or if 0x00 is missing.
//
// The list is written in ascending order starting with 0x00, as SPC-4
// requires, so callers need not sort it. The interface standards define
// this response, not TCG; SIIS refers to them for every interface.
//
// Ref: SPC-4 §7.7.1.3, Table 512; SIIS v1.20 §4.6.1, §6.6.2.
func EncodeSecurityProtocolList(protos []SecurityProtocol) ([]byte, error) {
	sorted := append([]SecurityProtocol(nil), protos...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	for i, p := range sorted {
		switch {
		case p < 0 || p > 0xFF:
			return nil, fmt.Errorf("%w: protocol %d does not fit in a byte",
				ErrInvalidSecurityProtocolList, p)
		case i > 0 && sorted[i-1] == p:
			return nil, fmt.Errorf("%w: protocol 0x%02x appears twice",
				ErrInvalidSecurityProtocolList, p)
		}
	}
	if len(sorted) == 0 || sorted[0] != SecurityProtocolInformation {
		return nil, fmt.Errorf("%w: protocol 0x00 is missing", ErrInvalidSecurityProtocolList)
	}

	b := make([]byte, securityProtocolListHeaderSize, securityProtocolListHeaderSize+len(sorted))
	binary.BigEndian.PutUint16(b[6:8], uint16(len(sorted)))
	for _, p := range sorted {
		b = append(b, byte(p))
	}
	return b, nil
}

// ParseSecurityProtocolList parses the supported security protocol list,
// the response to security protocol 0x00 with SP Specific 0x0000.
//
// Parameters:
//   - b: the response, usually a host buffer that is longer than the list
//     and padded with zeros.
//
// Returns the protocols in the order the device lists them, or an error
// wrapping ErrInvalidSecurityProtocolList if b is shorter than the header
// or than the list length it declares.
//
// The parser does not check the order of the list: hosts only ask whether
// a protocol is present.
//
// Ref: SPC-4 §7.7.1.3, Table 512.
func ParseSecurityProtocolList(b []byte) ([]SecurityProtocol, error) {
	if len(b) < securityProtocolListHeaderSize {
		return nil, fmt.Errorf("%w: %d bytes are shorter than the header",
			ErrInvalidSecurityProtocolList, len(b))
	}
	n := int(binary.BigEndian.Uint16(b[6:8]))
	if securityProtocolListHeaderSize+n > len(b) {
		return nil, fmt.Errorf("%w: list of %d protocols exceeds %d bytes",
			ErrInvalidSecurityProtocolList, n, len(b))
	}
	protos := make([]SecurityProtocol, 0, n)
	for _, p := range b[securityProtocolListHeaderSize : securityProtocolListHeaderSize+n] {
		protos = append(protos, SecurityProtocol(p))
	}
	return protos, nil
}
