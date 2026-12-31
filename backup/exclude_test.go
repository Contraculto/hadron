package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestExcludeMatcher(t *testing.T) {
	tests := []struct {
		pattern string
		rel     string
		isDir   bool
		want    bool
	}{
		{"*.tmp", "a.tmp", false, true},
		{"*.tmp", "docs/a.tmp", false, true},
		{"*.tmp", "docs/a.txt", false, false},
		{".git", ".git", true, true},
		{".git", "sub/.git", true, true},
		{".git/", ".git", true, true},
		{".git/", ".git", false, false}, // directory-only pattern
		{"build/*.log", "build/x.log", false, true},
		{"build/*.log", "other/build/x.log", false, false},
		{"docs/secret.txt", "docs/secret.txt", false, true},
		{"docs/secret.txt", "secret.txt", false, false},
		{"", "anything", false, false},
		{"   ", "anything", false, false},
		{"a[", "a[", false, false}, // malformed pattern never matches
	}
	for _, tc := range tests {
		m := newExcludeMatcher([]string{tc.pattern})
		if got := m.matches(tc.rel, tc.isDir); got != tc.want {
			t.Errorf("%q vs %q (dir=%v) = %v, want %v", tc.pattern, tc.rel, tc.isDir, got, tc.want)
		}
	}
}

func TestExcludeMatcherAncestors(t *testing.T) {
	m := newExcludeMatcher([]string{".git/", "build"})
	if !m.excluded("sub/.git/objects/x", false) {
		t.Fatal("file under an excluded directory should be excluded")
	}
	if !m.excluded("a/build/x", false) {
		t.Fatal("file under an excluded base-name directory should be excluded")
	}
	if m.excluded("sub/main.go", false) {
		t.Fatal("unrelated path excluded")
	}
}

func TestScanLocalPrunesExcluded(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"keep.txt":           "k",
		"skip.tmp":           "s",
		".git/config":        "git",
		"build/out.log":      "log",
		"docs/keep.txt":      "k",
		"docs/ignored.tmp":   "s",
		"node_modules/x/y.j": "j",
	})
	entries, err := scanLocal(dir, newPathFilter(nil, []string{"*.tmp", ".git/", "build", "node_modules"}))
	if err != nil {
		t.Fatalf("scanLocal: %v", err)
	}
	var files, dirs []string
	for _, e := range entries {
		if e.Dir {
			dirs = append(dirs, e.Rel)
		} else {
			files = append(files, e.Rel)
		}
	}
	if !equalStrings(files, []string{"docs/keep.txt", "keep.txt"}) {
		t.Fatalf("files = %v", files)
	}
	if !equalStrings(dirs, []string{"docs"}) {
		t.Fatalf("dirs = %v", dirs)
	}
}

func TestExcludedFileIsNotUploaded(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"keep.txt": "k", "junk.tmp": "j"})
	fr := newFakeRemote(rootNode())
	res, err := newTestEngine(t, fr, local, "", func(o *Options) {
		o.Exclude = []string{"*.tmp"}
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Uploaded != 1 {
		t.Fatalf("res = %+v", res)
	}
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, []string{"keep.txt"}) {
		t.Fatalf("remote = %v", got)
	}
}

// Excluding a file that was synced before must not look like a local deletion.
func TestExcludingSyncedFileKeepsTheRemoteCopy(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"keep.txt": "k", "secret.txt": "s"})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")

	if _, err := newTestEngine(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	res, err := newTestEngine(t, fr, local, statePath, func(o *Options) {
		o.Exclude = []string{"secret.txt"}
		o.DeleteRemote = true // even with deletion enabled
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if res.Deleted != 0 || len(fr.trashed) != 0 {
		t.Fatalf("exclusion trashed remote data: %+v", res)
	}
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, []string{"keep.txt", "secret.txt"}) {
		t.Fatalf("remote = %v, want both files kept", got)
	}
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, known := idx.Entries["secret.txt"]; known {
		t.Fatalf("excluded entry still indexed: %v", idx.Entries)
	}
	if _, known := idx.Entries["keep.txt"]; !known {
		t.Fatal("unrelated entry was dropped from the index")
	}
	// Re-including the file uploads it again rather than resurrecting anything.
	if err := os.Remove(filepath.Join(local, "secret.txt")); err != nil {
		t.Fatal(err)
	}
	res, err = newTestEngine(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("third Run: %v", err)
	}
	if res.Pending() != 0 {
		t.Fatalf("third run = %+v", res)
	}
}

func TestExcludedPathNeverBecomesAConflict(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"junk.tmp": "local"})
	fr := newFakeRemote(rootNode())
	fr.putRemoteFile(t, rootNode(), "junk.tmp", []byte("remote version"))

	// Two-way with no exclusions would conflict; with the exclusion nothing
	// happens in either direction.
	res, err := newTestEngine(t, fr, local, "", func(o *Options) {
		o.Mode = ModeTwoWay
		o.Exclude = []string{"*.tmp"}
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Conflicts) != 0 || res.Pending() != 0 {
		t.Fatalf("res = %+v", res)
	}
}
