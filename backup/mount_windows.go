//go:build windows

package backup

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func mountIdentity(root string) (string, string, error) {
	serial, fstype, err := volumeInfo(root)
	if err != nil {
		return "", "", err
	}
	return fmt.Sprintf("vol:%d", serial), fstype, nil
}

func mountDev(root string) (uint64, error) {
	if _, err := os.Stat(root); err != nil {
		return 0, err
	}
	serial, _, err := volumeInfo(root)
	return uint64(serial), err
}

func stableMountID(string) string { return "" }

func mountSource(root string) (string, string, error) {
	serial, fstype, err := volumeInfo(root)
	if err != nil {
		return "", "", err
	}
	return fmt.Sprintf("vol:%d", serial), fstype, nil
}

func volumeInfo(root string) (uint32, string, error) {
	volRoot := filepath.VolumeName(root)
	if volRoot == "" {
		abs, err := filepath.Abs(root)
		if err != nil {
			return 0, "", err
		}
		volRoot = filepath.VolumeName(abs)
	}
	volRoot += `\`
	rootPtr, err := windows.UTF16PtrFromString(volRoot)
	if err != nil {
		return 0, "", err
	}
	fsBuf := make([]uint16, 256)
	var serial uint32
	if err := windows.GetVolumeInformation(rootPtr, nil, 0, &serial, nil, nil, &fsBuf[0], uint32(len(fsBuf))); err != nil {
		return 0, "", err
	}
	return serial, windows.UTF16ToString(fsBuf), nil
}
