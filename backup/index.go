package backup

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Entry kinds recorded in the index.
const (
	KindFile = "file"
	KindDir  = "dir"
)

// Entry is what the engine knew about one relative path after the last
// successful sync: enough to tell local edits and remote drift apart.
//
// RemoteRev/RemoteName/ParentID make two-way sync possible: the revision ID
// changes whenever content changes, and the link ID plus parent ID identify a
// node across renames and moves. Indexes written by older versions lack them;
// remote change detection then falls back to the remote size for one run and the
// entries are upgraded in place.
type Entry struct {
	Kind       string `json:"kind"`
	LinkID     string `json:"link_id"`
	Size       int64  `json:"size,omitempty"`        // local size at last sync
	ModTime    int64  `json:"mtime_ns,omitempty"`    // local mtime (ns) at last sync
	RemoteSize int64  `json:"remote_size,omitempty"` // remote stored size at last sync
	RemoteRev  string `json:"remote_rev,omitempty"`  // active revision ID at last sync
	RemoteName string `json:"remote_name,omitempty"` // remote name at last sync
	ParentID   string `json:"parent_id,omitempty"`   // remote parent link ID at last sync
}

// Index is the persisted view of the last successful sync, keyed by
// slash-separated path relative to the backup root ("" is the root itself).
type Index struct {
	// Entries must not be nil after LoadIndex.
	Entries map[string]Entry `json:"entries"`
	// MountID and MountFS pin LocalRoot to one filesystem (UUID and type), so
	// an unmounted drive whose mountpoint directory still exists is caught.
	// Recorded on first run; empty in indexes from older versions.
	MountID string `json:"mount_id,omitempty"`
	MountFS string `json:"mount_fs,omitempty"`

	path  string
	dirty bool
}

// LoadIndex reads the index at path. A missing file yields an empty index; a
// corrupt file yields an empty index and an error the caller may log — losing
// the index only costs extra uploads and conflict reports, never remote data.
func LoadIndex(path string) (*Index, error) {
	idx := &Index{Entries: map[string]Entry{}, path: path}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return idx, nil
	}
	if err != nil {
		return idx, fmt.Errorf("read index: %w", err)
	}
	parsed := &Index{}
	if err := json.Unmarshal(data, parsed); err != nil {
		return idx, fmt.Errorf("parse index %s: %w", path, err)
	}
	if parsed.Entries != nil {
		idx.Entries = parsed.Entries
	}
	idx.MountID = parsed.MountID
	idx.MountFS = parsed.MountFS
	return idx, nil
}

// Set records an entry and marks the index dirty only when something changed.
func (i *Index) Set(rel string, e Entry) {
	if old, ok := i.Entries[rel]; ok && old == e {
		return
	}
	i.Entries[rel] = e
	i.dirty = true
}

// Delete forgets an entry and marks the index dirty.
func (i *Index) Delete(rel string) {
	if _, ok := i.Entries[rel]; !ok {
		return
	}
	delete(i.Entries, rel)
	i.dirty = true
}

// Dirty reports whether there are unsaved changes.
func (i *Index) Dirty() bool { return i.dirty }

// Save writes the index atomically (temp file + rename) when it has changed.
// An empty path keeps the index in memory only.
func (i *Index) Save() error {
	if !i.dirty || i.path == "" {
		return nil
	}
	data, err := json.Marshal(struct {
		Entries map[string]Entry `json:"entries"`
		MountID string           `json:"mount_id,omitempty"`
		MountFS string           `json:"mount_fs,omitempty"`
	}{i.Entries, i.MountID, i.MountFS})
	if err != nil {
		return fmt.Errorf("encode index: %w", err)
	}
	dir := filepath.Dir(i.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create index dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".index-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp index: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op once renamed
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp index: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp index: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp index: %w", err)
	}
	if err := os.Rename(tmpName, i.path); err != nil {
		return fmt.Errorf("replace index: %w", err)
	}
	i.dirty = false
	return nil
}

// Snapshot returns a copy of the entries, safe to read while the engine runs.
func (i *Index) Snapshot() map[string]Entry {
	out := make(map[string]Entry, len(i.Entries))
	for k, v := range i.Entries {
		out[k] = v
	}
	return out
}
