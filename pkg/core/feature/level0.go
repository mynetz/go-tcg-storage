// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Level 0 Discovery response framing

package feature

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
)

// Level0HeaderSize is the size of the Level 0 Discovery header in bytes;
// the feature descriptors start right after it.
//
// Ref: Core Spec §3.3.6.2, Table 38.
const Level0HeaderSize = 48

// descriptorHeaderSize is the size of the header of a feature descriptor in
// bytes.
//
// Ref: Core Spec §3.3.6.3, Table 41.
const descriptorHeaderSize = 4

// maxDescriptorDataSize is the largest feature dependent data a descriptor
// can carry: the one-byte Length field rounded down to a multiple of 4.
//
// Ref: Core Spec §3.3.6.3.1.3.
const maxDescriptorDataSize = 252

var (
	// ErrInvalidLevel0 reports a Level 0 Discovery response that cannot be
	// parsed.
	ErrInvalidLevel0 = errors.New("invalid Level 0 Discovery response")
	// ErrInvalidDescriptor reports a feature descriptor that cannot be
	// encoded.
	ErrInvalidDescriptor = errors.New("invalid feature descriptor")
)

// Level0Header is the header of a Level 0 Discovery response.
//
// Ref: Core Spec §3.3.6.2, Table 39.
type Level0Header struct {
	// Length counts the bytes after this field: the rest of the header and
	// all feature descriptors.
	Length uint32
	// MajorVersion is the data structure major version, 0x0000 in Core
	// Spec v2.01.
	MajorVersion uint16
	// MinorVersion is the data structure minor version, 0x0001 in Core
	// Spec v2.01.
	MinorVersion uint16
	_            [8]byte
	// Vendor holds vendor specific bytes.
	Vendor [32]byte
}

// Descriptor is a feature descriptor of a Level 0 Discovery response.
//
// Ref: Core Spec §3.3.6.3, Table 41.
type Descriptor struct {
	// Code identifies the feature.
	Code FeatureCode
	// Version is the version of the descriptor format, from 0 to 15.
	Version uint8
	// Data is the feature dependent data, from byte 4 of the descriptor on.
	Data []byte
}

// EncodeLevel0 encodes a Level 0 Discovery response.
//
// Parameters:
//   - hdr: the header. Its Length field is ignored; EncodeLevel0 computes
//     it from the descriptors.
//   - descs: the feature descriptors, in any order.
//
// Returns the encoded response, or an error wrapping ErrInvalidDescriptor
// if a descriptor has a version above 15, feature dependent data that is
// not a multiple of 4 bytes or longer than 252 bytes, or a feature code
// that another descriptor already uses.
//
// The descriptors are written in order of increasing feature code, which
// the Core Spec requires, so callers need not sort them. A malformed
// descriptor is rejected instead of written: its Length field would make
// a host misparse every descriptor after it.
//
// Ref: Core Spec §3.3.6.2 and §3.3.6.3, Tables 38–41.
func EncodeLevel0(hdr Level0Header, descs ...Descriptor) ([]byte, error) {
	sorted := append([]Descriptor(nil), descs...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Code < sorted[j].Code })

	size := Level0HeaderSize
	for i, d := range sorted {
		switch {
		case d.Version > 0xF:
			return nil, fmt.Errorf("%w: feature 0x%04x: version %d does not fit in 4 bits",
				ErrInvalidDescriptor, uint16(d.Code), d.Version)
		case len(d.Data)%4 != 0 || len(d.Data) > maxDescriptorDataSize:
			return nil, fmt.Errorf("%w: feature 0x%04x: length %d is not a multiple of 4 up to %d",
				ErrInvalidDescriptor, uint16(d.Code), len(d.Data), maxDescriptorDataSize)
		case i > 0 && sorted[i-1].Code == d.Code:
			return nil, fmt.Errorf("%w: feature 0x%04x appears twice",
				ErrInvalidDescriptor, uint16(d.Code))
		}
		size += descriptorHeaderSize + len(d.Data)
	}
	// The Length field counts everything after itself.
	hdr.Length = uint32(size - 4)

	buf := bytes.NewBuffer(make([]byte, 0, size))
	if err := binary.Write(buf, binary.BigEndian, &hdr); err != nil {
		return nil, err
	}
	for _, d := range sorted {
		buf.Write([]byte{byte(d.Code >> 8), byte(d.Code), d.Version << 4, byte(len(d.Data))})
		buf.Write(d.Data)
	}
	return buf.Bytes(), nil
}

// ParseLevel0 parses a Level 0 Discovery response.
//
// Parameters:
//   - b: the response, usually a host buffer that is longer than the
//     response and padded with zeros.
//
// Returns the header and the feature descriptors in the order they appear,
// or an error wrapping ErrInvalidLevel0 if b is shorter than the header, or
// if a descriptor that starts within the parameter data does not fit in b.
// The Data of each descriptor is a copy, so b may be reused.
//
// The parser follows the drives in the field instead of rejecting every
// deviation from the specification: a descriptor ends where its own Length
// field says, even beyond the parameter data, and a Length field too small
// to cover the header yields no descriptors. Deciding what an empty
// response means is up to the caller.
//
// Ref: Core Spec §3.3.6.2 and §3.3.6.3, Tables 38–41.
func ParseLevel0(b []byte) (Level0Header, []Descriptor, error) {
	var hdr Level0Header
	if len(b) < Level0HeaderSize {
		return hdr, nil, fmt.Errorf("%w: %d bytes are shorter than the header",
			ErrInvalidLevel0, len(b))
	}
	if err := binary.Read(bytes.NewReader(b[:Level0HeaderSize]), binary.BigEndian, &hdr); err != nil {
		return hdr, nil, err
	}

	// The parameter data ends Length bytes after the Length field. int64
	// keeps the sum from overflowing where int has 32 bits.
	end := int64(4) + int64(hdr.Length)
	var descs []Descriptor
	for off := int64(Level0HeaderSize); off < end; {
		if off+descriptorHeaderSize > int64(len(b)) {
			return hdr, nil, fmt.Errorf("%w: descriptor header at byte %d is truncated",
				ErrInvalidLevel0, off)
		}
		h := b[off : off+descriptorHeaderSize]
		code := FeatureCode(binary.BigEndian.Uint16(h[0:2]))
		dataEnd := off + descriptorHeaderSize + int64(h[3])
		if dataEnd > int64(len(b)) {
			return hdr, nil, fmt.Errorf("%w: descriptor 0x%04x at byte %d is truncated",
				ErrInvalidLevel0, uint16(code), off)
		}
		descs = append(descs, Descriptor{
			Code:    code,
			Version: h[2] >> 4,
			Data:    bytes.Clone(b[off+descriptorHeaderSize : dataEnd]),
		})
		off = dataEnd
	}
	return hdr, descs, nil
}
