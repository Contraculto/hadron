package backup

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strings"
)

// ErrMountMismatch is returned (wrapped) by Plan and Run when LocalRoot sits on
// a different filesystem or device than the mount identity recorded in the
// index — the signature of an unmounted drive whose mountpoint folder still
// exists on the parent disk. No scan, upload, trash, or deletion happens on a
// mismatch; once the recorded filesystem is mounted again, runs proceed.
var ErrMountMismatch = errors.New("backup: local root mount identity mismatch")

// lookupMount returns a stable identity and filesystem type of the mount
// covering root. Variable so tests can substitute fixtures.
var lookupMount = mountIdentity

// mountCovers reports whether mountPoint contains root, boundary-aware.
func mountCovers(root, mountPoint string) bool {
	r := path.Clean(filepath.ToSlash(root))
	mp := path.Clean(filepath.ToSlash(mountPoint))
	if mp == "/" || r == mp {
		return true
	}
	return strings.HasPrefix(r, strings.TrimSuffix(mp, "/")+"/")
}

func unescapeMount(s string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(s)
}

// CheckMount verifies that root sits on the recorded mount identity (wantID,
// wantFS). A nil lookup uses the host mount table. Every refusal wraps
// ErrMountMismatch so callers can use errors.Is.
func CheckMount(root, wantID, wantFS string, lookup func(string) (string, string, error)) error {
	if lookup == nil {
		lookup = lookupMount
	}
	id, fs, err := lookup(root)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMountMismatch, err)
	}
	if id != wantID || fs != wantFS {
		return fmt.Errorf("%w: root is on id=%q fs=%q, index recorded id=%q fs=%q (drive unmounted, moved, or replaced)",
			ErrMountMismatch, id, fs, wantID, wantFS)
	}
	return nil
}

// checkMount locks an index to the filesystem LocalRoot lives on. The first
// identity seen (or an explicit AllowMountChange rebind) marks the index dirty
// so Run's normal save persists it together with the entries — a refused run
// never writes the index file on its own.
func (e *Engine) checkMount() error {
	id, fs, err := lookupMount(e.opts.LocalRoot)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMountMismatch, err)
	}
	if e.idx.MountID == "" || e.opts.AllowMountChange {
		if e.idx.MountID == id && e.idx.MountFS == fs {
			return nil
		}
		e.idx.MountID, e.idx.MountFS = id, fs
		e.idx.dirty = true
		return nil
	}
	return CheckMount(e.opts.LocalRoot, e.idx.MountID, e.idx.MountFS,
		func(string) (string, string, error) { return id, fs, nil })
}
