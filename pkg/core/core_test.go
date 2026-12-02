// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package core

import (
	"errors"
	"reflect"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/feature"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// The captures below are Level 0 Discovery responses read from real drives,
// up to the end of the parameter data. They pin the parsing in Discovery0
// against drives in the field.

// captureSamsung860EVO is the Level 0 Discovery response of a Samsung SSD
// 860 EVO (SATA, Opal SSC 2), locked and with MBR shadowing enabled.
var captureSamsung860EVO = []byte{
	0, 0, 0, 144, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 1, 16, 12, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 2, 16, 12, 31, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 3, 16, 28, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0,
	0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0,
	2, 2, 16, 12, 0, 0, 0, 9, 0, 160, 0, 0, 0, 0, 0, 1,
	2, 3, 16, 16, 16, 4, 0, 1, 0, 0, 4, 0, 9, 0, 0, 0,
	0, 0, 0, 0,
}

// captureSamsung970EVOPlus is the Level 0 Discovery response of a Samsung
// SSD 970 EVO Plus 500GB (NVMe, Opal SSC 2).
var captureSamsung970EVOPlus = []byte{
	0, 0, 0, 180, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 1, 16, 12, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 2, 16, 12, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 3, 16, 28, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0,
	0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0,
	2, 2, 16, 12, 0, 0, 0, 9, 0, 160, 0, 0, 0, 0, 0, 1,
	2, 3, 16, 16, 16, 4, 0, 1, 0, 0, 4, 0, 9, 0, 0, 0,
	0, 0, 0, 0, 4, 2, 16, 12, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 4, 3, 16, 16, 128, 0, 0, 0, 0, 0, 0, 9,
	0, 0, 0, 8, 0, 0, 0, 8,
}

// captureSabrentRocket4 is the Level 0 Discovery response of a Sabrent
// Rocket 4.0 2TB (NVMe, Pyrite SSC 1). The capture ends 4 bytes before the
// declared length, inside the reserved bytes of the Block SID descriptor;
// in the buffer of Discovery0 they read as zero.
var captureSabrentRocket4 = []byte{
	0, 0, 0, 112, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 1, 16, 12, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 2, 32, 12, 65, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	3, 2, 16, 16, 7, 254, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 4, 2, 16, 12, 0, 0, 0, 0, 0, 0, 0, 0,
}

// captureSamsungMZ1LB1T9HALS is the Level 0 Discovery response of a
// SAMSUNG MZ1LB1T9HALS-00007 (NVMe, Opal SSC 2). The capture ends 4 bytes
// before the declared length, before the MaximumRangesPerNamespace field
// of the Namespace Locking descriptor; in the buffer of Discovery0 it reads
// as zero.
var captureSamsungMZ1LB1T9HALS = []byte{
	0, 0, 0, 180, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 1, 16, 12, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 2, 16, 12, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 3, 16, 28, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0,
	0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0,
	2, 2, 16, 12, 0, 0, 0, 9, 0, 160, 0, 0, 0, 0, 0, 1,
	2, 3, 16, 16, 16, 4, 0, 1, 0, 0, 4, 0, 9, 0, 0, 0,
	0, 0, 0, 0, 4, 2, 16, 12, 2, 1, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 4, 3, 16, 16, 128, 0, 0, 0, 0, 0, 0, 9,
	0, 0, 0, 8,
}

// captureWDSN740 is the Level 0 Discovery response of a WD PC SN740
// SDDPNQD-1T00 (NVMe, Pyrite SSC 2).
var captureWDSN740 = []byte{
	0, 0, 0, 148, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 1, 16, 12, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 2, 32, 12, 65, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	3, 3, 16, 16, 127, 254, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 4, 2, 16, 12, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 4, 4, 16, 32, 0, 0, 2, 0, 0, 0, 0, 30,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
}

// TestDiscovery0Captures parses the captured Level 0 Discovery responses
// and compares every field of the result.
//
// Ref: Core Spec §3.3.6 "Level 0 Discovery", Tables 38–41.
func TestDiscovery0Captures(t *testing.T) {
	samsungGeometry := &feature.Geometry{
		Align:                true,
		LogicalBlockSize:     512,
		AlignmentGranularity: 8,
	}
	samsungOpalV2 := &feature.OpalV2{
		CommonSSC:                  feature.CommonSSC{BaseComID: 0x1004, NumComID: 1},
		NumLockingSPAdminSupported: 4,
		NumLockingSPUserSupported:  9,
	}
	tests := []struct {
		name    string
		capture []byte
		want    Level0Discovery
	}{
		{
			name:    "Samsung 860 EVO",
			capture: captureSamsung860EVO,
			want: Level0Discovery{
				MinorVersion: 1,
				TPer:         &feature.TPer{SyncSupported: true, StreamingSupported: true},
				Locking: &feature.Locking{
					LockingSupported: true,
					LockingEnabled:   true,
					Locked:           true,
					MediaEncryption:  true,
					MBREnabled:       true,
					MBRShadowing:     true,
				},
				Geometry:  samsungGeometry,
				DataStore: &feature.DataStore{},
				OpalV2:    samsungOpalV2,
			},
		},
		{
			name:    "Samsung 970 EVO Plus",
			capture: captureSamsung970EVOPlus,
			want: Level0Discovery{
				MinorVersion: 1,
				TPer:         &feature.TPer{SyncSupported: true, StreamingSupported: true},
				Locking: &feature.Locking{
					LockingSupported: true,
					MediaEncryption:  true,
					MBRShadowing:     true,
				},
				Geometry:  samsungGeometry,
				DataStore: &feature.DataStore{},
				OpalV2:    samsungOpalV2,
				BlockSID:  &feature.BlockSID{},
				NamespaceLocking: &feature.NamespaceLocking{
					Range_C:                   true,
					MaximumKeyCount:           9,
					UnusedKeyCount:            8,
					MaximumRangesPerNamespace: 8,
				},
			},
		},
		{
			name:    "Sabrent Rocket 4.0",
			capture: captureSabrentRocket4,
			want: Level0Discovery{
				MinorVersion: 1,
				TPer:         &feature.TPer{SyncSupported: true, StreamingSupported: true},
				Locking:      &feature.Locking{LockingSupported: true},
				PyriteV1: &feature.PyriteV1{
					CommonSSC: feature.CommonSSC{BaseComID: 0x07FE, NumComID: 1},
				},
				BlockSID: &feature.BlockSID{},
			},
		},
		{
			name:    "Samsung MZ1LB1T9HALS",
			capture: captureSamsungMZ1LB1T9HALS,
			want: Level0Discovery{
				MinorVersion: 1,
				TPer:         &feature.TPer{SyncSupported: true, StreamingSupported: true},
				Locking: &feature.Locking{
					LockingSupported: true,
					MediaEncryption:  true,
					MBRShadowing:     true,
				},
				Geometry:  samsungGeometry,
				DataStore: &feature.DataStore{},
				OpalV2:    samsungOpalV2,
				BlockSID: &feature.BlockSID{
					SIDAuthenticationBlockedState: true,
					HardwareReset:                 true,
				},
				NamespaceLocking: &feature.NamespaceLocking{
					Range_C:         true,
					MaximumKeyCount: 9,
					UnusedKeyCount:  8,
				},
			},
		},
		{
			name:    "WD PC SN740",
			capture: captureWDSN740,
			want: Level0Discovery{
				MinorVersion: 1,
				TPer:         &feature.TPer{SyncSupported: true, StreamingSupported: true},
				Locking:      &feature.Locking{LockingSupported: true},
				PyriteV2: &feature.PyriteV2{
					CommonSSC: feature.CommonSSC{BaseComID: 0x7FFE, NumComID: 1},
				},
				BlockSID: &feature.BlockSID{},
				DataRemoval: &feature.DataRemoval{
					SupportedMechanisms: feature.DataRemovalBlockErase,
					Times:               [6]uint16{0, 30, 0, 0, 0, 0},
				},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := &Core{DriveIntf: &fakeDrive{recv: tc.capture}}
			if err := c.Discovery0(); err != nil {
				t.Fatalf("Discovery0: %v", err)
			}
			// Compare field by field, so a failure names the feature.
			got, want := reflect.ValueOf(*c.Level0Discovery), reflect.ValueOf(tc.want)
			for i := 0; i < got.NumField(); i++ {
				g, w := got.Field(i).Interface(), want.Field(i).Interface()
				if !reflect.DeepEqual(g, w) {
					t.Errorf("%s = %+v, want %+v", got.Type().Field(i).Name, g, w)
				}
			}
		})
	}
}

// TestNewCoreFromDrive creates a Core for an open drive and checks that
// Level 0 Discovery ran.
//
// Ref: Core Spec §3.3.6 "Level 0 Discovery".
func TestNewCoreFromDrive(t *testing.T) {
	d := &fakeDrive{recv: captureWDSN740}
	c, err := NewCoreFromDrive(d)
	if err != nil {
		t.Fatalf("NewCoreFromDrive: %v", err)
	}
	if c.DriveIntf != drive.DriveIntf(d) {
		t.Errorf("DriveIntf = %v, want the drive passed in", c.DriveIntf)
	}
	if c.PyriteV2 == nil || c.PyriteV2.BaseComID != 0x7FFE {
		t.Errorf("PyriteV2 = %+v, want base ComID 0x7FFE", c.PyriteV2)
	}
}

// TestNewCoreFromDriveNotSupported checks that a drive rejecting Level 0
// Discovery yields ErrNotSupported.
func TestNewCoreFromDriveNotSupported(t *testing.T) {
	if _, err := NewCoreFromDrive(&fakeDrive{err: drive.ErrNotSupported}); !errors.Is(err, ErrNotSupported) {
		t.Errorf("NewCoreFromDrive error = %v, want %v", err, ErrNotSupported)
	}
}
