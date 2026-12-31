//go:build darwin

package backup

import (
	"fmt"
	"syscall"
)

func mountIdentity(root string) (string, string, error) {
	_, fstype, err := mountSource(root)
	if err != nil {
		return "", "", err
	}
	dev, err := mountDev(root)
	if err != nil {
		return "", "", err
	}
	return fmt.Sprintf("dev:%d", dev), fstype, nil
}

func mountDev(root string) (uint64, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(root, &st); err != nil {
		return 0, err
	}
	return uint64(st.Dev), nil
}

func stableMountID(string) string { return "" }

func mountSource(root string) (string, string, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(root, &st); err != nil {
		return "", "", err
	}
	return int8Name(st.Mntfromname[:]), int8Name(st.Fstypename[:]), nil
}

func int8Name(b []int8) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}
