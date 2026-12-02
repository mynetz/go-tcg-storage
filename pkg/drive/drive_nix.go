// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package drive

import (
	"os"
)

// Open opens a drive.
//
// Parameters:
//   - device: the path of a device node, such as /dev/nvme0, or of the
//     UNIX socket of a TPer emulator.
//
// Returns the drive; ErrDeviceNotSupported if the device node is neither
// an NVMe nor a SCSI device; or the error of opening the device node or of
// connecting to the emulator.
//
// A UNIX socket is taken to be a TPer emulator that speaks the TPer
// socket protocol of package tpersock. Tools that open drives by path
// thereby reach an emulator without any change.
func Open(device string) (DriveIntf, error) {
	if fi, err := os.Stat(device); err == nil && fi.Mode().Type() == os.ModeSocket {
		s, err := openSocket(device)
		if err != nil {
			return nil, err
		}
		return s, nil
	}

	d, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}

	if isNVME(d) {
		return NVMEDrive(d), nil
	} else if isSCSI(d) {
		return SCSIDrive(d), nil
	}

	if err := d.Close(); err != nil {
		return nil, err
	}
	return nil, ErrDeviceNotSupported
}
