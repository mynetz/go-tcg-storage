package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

var (
	outputFmt = flag.String("output", "table", "Output format; one of [table, json, openmetrics]")
	noHeader  = flag.Bool("no-header", false, "Supress the header in table format output")
)

type DeviceState struct {
	Device   string
	Identity *drive.Identity
	Level0   *core.Level0Discovery
}

type Devices []DeviceState

// main prints the identity and the Level 0 Discovery state of the devices
// named on the command line, or of every block device, in the format the
// flags select.
//
// A named device is opened as it is given, so it can be a device node or
// the UNIX socket of a TPer emulator, which drive.Open also accepts.
func main() {
	flag.Usage = func() {
		fmt.Printf("Usage: %s [flags] [device ...]\n", os.Args[0])
		fmt.Println()
		fmt.Println("Shows the devices given as device nodes or as UNIX sockets of TPer")
		fmt.Println("emulators, or else every block device in /sys/class/block.")
		fmt.Println()
		flag.PrintDefaults()
		fmt.Println()
		fmt.Println("The following state flags might be shown:")
		fmt.Println("  L/l - Locking is supported and is enabled (L) or disabled (l)")
		fmt.Println("  M/m - MBR is enabled and is active (M) or hidden (m)")
		fmt.Println("  E   - The device has media encryption")
		fmt.Println("  P   - The Admin SP SID PIN is set to MSID [Block SID feature specific]")
		fmt.Println("  !   - Authentication to Admin SP is blocked [Block SID feature specific]")
		fmt.Println()
	}
	flag.Parse()

	devices := flag.Args()
	var err error
	if len(devices) == 0 {
		if devices, err = blockDevices(); err != nil {
			log.Printf("Failed to enumerate block devices: %v", err)
			return
		}
	}

	var state Devices

	for _, devpath := range devices {
		core, err := core.NewCore(devpath)
		if err != nil {
			log.Printf("drive.Open(%s): %v", devpath, err)
			continue
		}
		defer func() {
			if err := core.Close(); err != nil {
				fmt.Println(err)
			}
		}()

		state = append(state, DeviceState{
			Device:   devpath,
			Identity: core.Identity,
			Level0:   core.Level0Discovery,
		})
	}

	switch *outputFmt {
	case "json":
		err = outputJSON(state)
	case "openmetrics":
		err = outputMetrics(state)
	case "table":
		err = outputTable(state)
	default:
		fmt.Printf("Unsupported output format %q\n", *outputFmt)
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}

// blockDevices finds the block devices to read.
//
// Returns the device nodes of the block devices in /sys/class/block that
// have a device link, which partitions lack, or the error of reading
// /sys/class/block. A block device without a node in /dev is logged and
// skipped.
func blockDevices() ([]string, error) {
	sysblk, err := os.ReadDir("/sys/class/block/")
	if err != nil {
		return nil, err
	}
	var devices []string
	for _, fi := range sysblk {
		devname := fi.Name()
		if _, err := os.Stat(filepath.Join("/sys/class/block", devname, "device")); os.IsNotExist(err) {
			continue
		}
		devpath := filepath.Join("/dev", devname)
		if _, err := os.Stat(devpath); os.IsNotExist(err) {
			log.Printf("Failed to find device node %s", devpath)
			continue
		}
		devices = append(devices, devpath)
	}
	return devices, nil
}

func outputJSON(state Devices) error {
	b, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	if _, err := os.Stdout.Write(b); err != nil {
		return err
	}
	return nil
}

func sscFeatures(l0 *core.Level0Discovery) []string {
	feat := []string{}
	if l0.Enterprise != nil {
		feat = append(feat, "Enterprise")
	}
	if l0.OpalV1 != nil {
		feat = append(feat, "Opal 1")
	}
	if l0.OpalV2 != nil {
		feat = append(feat, "Opal 2")
	}
	if l0.Opalite != nil {
		feat = append(feat, "Opalite")
	}
	if l0.PyriteV1 != nil {
		feat = append(feat, "Pyrite 1")
	}
	if l0.PyriteV2 != nil {
		feat = append(feat, "Pyrite 2")
	}
	if l0.RubyV1 != nil {
		feat = append(feat, "Ruby 1")
	}
	return feat
}

func outputTable(state Devices) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	if !*noHeader {
		if _, err := fmt.Fprintf(w, "DEVICE\tMODEL\tSERIAL\tFIRMWARE\tPROTOCOL\tSSC\tSTATE\n"); err != nil {
			return err
		}
	}
	for _, s := range state {
		var feat []string
		state := ""
		if s.Level0 != nil {
			feat = sscFeatures(s.Level0)
			if l := s.Level0.Locking; l != nil {
				if l.LockingEnabled {
					state += "L"
				} else if l.LockingSupported {
					state += "l"
				}

				if l.MBREnabled {
					if l.MBRDone {
						state += "m"
					} else {
						state += "M"
					}
				}
				if l.MediaEncryption {
					state += "E"
				}
				if l.MBRShadowing {
					state += "S"
				}
			}
			if b := s.Level0.BlockSID; b != nil {
				if !b.SIDValueState {
					state += "P"
				}
				if b.SIDAuthenticationBlockedState {
					state += "!"
				}
			}
		} else {
			state = "-"
			feat = []string{"-"}
		}

		if _, err := fmt.Fprint(w,
			s.Device, "\t",
			s.Identity.Model, "\t",
			s.Identity.SerialNumber, "\t",
			s.Identity.Firmware, "\t",
			s.Identity.Protocol, "\t",
			strings.Join(feat, ","), "\t",
			state, "\t",
			"\n"); err != nil {
			return err
		}
	}
	return w.Flush()
}
