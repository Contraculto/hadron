package backup

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// localEntry is one path discovered by scanLocal.
type localEntry struct {
	Rel     string // slash-separated, relative to the backup root
	Dir     bool
	Size    int64
	ModTime int64 // UnixNano
}

// scanLocal walks root and returns its directories and regular files, sorted
// by relative path. Symlinks, devices, sockets and pipes are skipped: a backup
// must not follow links out of the tree it was pointed at. Excluded paths are
// pruned (directories without descending into them).
func scanLocal(root string, filter pathFilter) ([]localEntry, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("stat backup folder: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("backup folder %s is not a directory", root)
	}

	var out []localEntry
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if filter.skip(rel, d.IsDir()) {
			if d.IsDir() {
				return filepath.SkipDir // prune the whole subtree
			}
			return nil
		}
		if d.IsDir() {
			out = append(out, localEntry{Rel: rel, Dir: true})
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		out = append(out, localEntry{
			Rel:     rel,
			Size:    fi.Size(),
			ModTime: fi.ModTime().UnixNano(),
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan %s: %w", root, err)
	}
	if len(filter.include.byBase) > 0 {
		// Base-glob traversal keeps unrelated directories open during the walk;
		// do not mirror a directory that holds no selected descendant unless the
		// directory itself is matched by Include.
		keepDirs := map[string]bool{}
		markParents := func(rel string) {
			for dir, _ := splitRel(rel); dir != ""; dir, _ = splitRel(dir) {
				keepDirs[dir] = true
			}
		}
		for _, l := range out {
			if !l.Dir {
				markParents(l.Rel)
			} else if filter.include.matches(l.Rel, true) || filter.include.coversAncestor(l.Rel) {
				keepDirs[l.Rel] = true
				markParents(l.Rel)
			}
		}
		kept := out[:0]
		for _, l := range out {
			if !l.Dir || keepDirs[l.Rel] {
				kept = append(kept, l)
			}
		}
		out = kept
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Rel < out[b].Rel })
	return out, nil
}
