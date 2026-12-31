//go:build linux

package backup

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func mountIdentity(root string) (string, string, error) {
	source, fstype, err := mountSource(root)
	if err != nil {
		return "", "", err
	}
	if id := stableMountID(source); id != "" {
		return id, fstype, nil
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

// stableMountID maps a mount source such as /dev/sde2 to its udev UUID link.
// by-uuid is preferred; by-partuuid covers filesystems without a filesystem
// UUID. Labels are not used because they are not unique. Returns "" when the
// mount source is not a block device with a udev link.
func stableMountID(source string) string {
	if !strings.HasPrefix(source, "/") {
		return ""
	}
	canon, err := filepath.EvalSymlinks(source)
	if err != nil {
		return ""
	}
	for _, link := range []struct{ dir, prefix string }{
		{"/dev/disk/by-uuid", "uuid:"},
		{"/dev/disk/by-partuuid", "partuuid:"},
	} {
		entries, err := os.ReadDir(link.dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			target, err := filepath.EvalSymlinks(filepath.Join(link.dir, e.Name()))
			if err == nil && target == canon {
				return link.prefix + e.Name()
			}
		}
	}
	return ""
}

// mountSource finds the mount covering root in /proc/self/mounts by longest
// prefix and returns its source and filesystem type.
func mountSource(root string) (string, string, error) {
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	f, err := os.Open("/proc/self/mounts")
	if err != nil {
		return "", "", err
	}
	defer func() { _ = f.Close() }()
	bestSource, bestFS, bestLen := "", "", -1
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		mountPoint := unescapeMount(fields[1])
		if mountCovers(root, mountPoint) && len(mountPoint) > bestLen {
			bestSource, bestFS, bestLen = unescapeMount(fields[0]), fields[2], len(mountPoint)
		}
	}
	if err := sc.Err(); err != nil {
		return "", "", err
	}
	if bestLen < 0 {
		return "", "", fmt.Errorf("no mount covers %s", root)
	}
	return bestSource, bestFS, nil
}
