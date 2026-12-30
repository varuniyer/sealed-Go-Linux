package main

import (
	"fmt"
	"path/filepath"
	"syscall"

	"commands/netlink"
)

// The constants are those of the kernel's linux/devlink.h.
const (
	devlinkReload          = 37
	devlinkParamSet        = 39
	devlinkBusName         = 1
	devlinkDeviceName      = 2
	devlinkParamName       = 81
	devlinkParamType       = 83
	devlinkParamValueData  = 86
	devlinkParamValueCMode = 87
	devlinkParamTypeFlag   = 6
	devlinkCModeDriverInit = 1
)

var matchingPaths = filepath.Glob

// enablePHC turns on the PTP hardware clock of the ENA device, which its driver does only as it reloads.
func enablePHC() error {
	const enaDevicePattern = "/sys/bus/pci/drivers/ena/*:*:*"
	devices, err := matchingPaths(enaDevicePattern)
	if err != nil {
		return err
	}
	if len(devices) != 1 {
		return fmt.Errorf("%d paths match %s, not one", len(devices), enaDevicePattern)
	}
	devlink, err := netlink.FamilyID("devlink")
	if err != nil {
		return err
	}
	bus, address := netlink.TextAttribute(devlinkBusName, "pci"), netlink.TextAttribute(devlinkDeviceName, filepath.Base(devices[0]))
	// A flag parameter is true when its value attribute is present, and the driver reads it as it initializes.
	_, err = netlink.Exchange(syscall.NETLINK_GENERIC, netlink.GenericMessage(devlink, devlinkParamSet, bus, address,
		netlink.TextAttribute(devlinkParamName, "enable_phc"),
		netlink.Attribute(devlinkParamValueCMode, []byte{devlinkCModeDriverInit}),
		netlink.Attribute(devlinkParamType, []byte{devlinkParamTypeFlag}),
		netlink.Attribute(devlinkParamValueData, nil)))
	if err != nil {
		return fmt.Errorf("setting enable_phc: %w", err)
	}
	if _, err := netlink.Exchange(syscall.NETLINK_GENERIC, netlink.GenericMessage(devlink, devlinkReload, bus, address)); err != nil {
		return fmt.Errorf("reloading the driver: %w", err)
	}
	return nil
}
