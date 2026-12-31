package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Contraculto/hadron/drive"
)

func TestPathFilterSkip(t *testing.T) {
	tests := []struct {
		name    string
		include []string
		rel     string
		isDir   bool
		want    bool
	}{
		{"no include syncs everything", nil, "anything/file.txt", false, false},
		{"include a folder covers its subtree", []string{"Photos"}, "Photos/2024/a.jpg", false, false},
		{"include a folder covers the folder itself", []string{"Photos"}, "Photos", true, false},
		{"unrelated folder is skipped", []string{"Photos"}, "Videos/a.mp4", false, true},
		{"parent of an included path is kept", []string{"docs/report.txt"}, "docs", true, false},
		{"unrelated parent is skipped", []string{"docs/report.txt"}, "other", true, true},
		{"included path inside included parent", []string{"docs/report.txt"}, "docs/report.txt", false, false},
		{"sibling of an included path is skipped", []string{"docs/report.txt"}, "docs/other.txt", false, true},
		{"glob include matches by base name", []string{"*.jpg"}, "a/b/c.jpg", false, false},
		{"glob include needs the dirs on the way", []string{"a/b/c.jpg"}, "a/b", true, false},
		{"base glob keeps first-level directory", []string{"*.jpg"}, "a", true, false},
		{"base glob keeps nested directory", []string{"*.jpg"}, "a/b", true, false},
		{"base glob skips non-matching nested file", []string{"*.jpg"}, "a/b/raw.png", false, true},
		{"exclude still prunes directory with base glob include", []string{"*.jpg"}, "junk.tmp", true, true},
		{"exclude wins over include", []string{"Photos"}, "Photos/junk.tmp", false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newPathFilter(tc.include, []string{"*.tmp"})
			if got := f.skip(tc.rel, tc.isDir); got != tc.want {
				t.Fatalf("skip(%q, dir=%v) = %v, want %v", tc.rel, tc.isDir, got, tc.want)
			}
		})
	}
}

func TestSelectiveSyncUploadsOnlyIncluded(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{
		"Photos/a.jpg":     "photo",
		"Photos/b.png":     "png",
		"Photos/raw/x.dng": "raw",
		"Videos/v.mp4":     "video",
		"notes.txt":        "notes",
	})
	fr := newFakeRemote(rootNode())
	res, err := newTestEngine(t, fr, local, "", func(o *Options) {
		o.Include = []string{"Photos"}
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Uploaded != 3 || res.Folders != 2 {
		t.Fatalf("res = %+v", res)
	}
	want := []string{"Photos", "Photos/a.jpg", "Photos/b.png", "Photos/raw", "Photos/raw/x.dng"}
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, want) {
		t.Fatalf("remote = %v, want %v", got, want)
	}
}

func TestSelectiveSyncNeverDownloadsUnincluded(t *testing.T) {
	local := t.TempDir()
	fr := newFakeRemote(rootNode())
	root := rootNode()
	// Remote has an included file and one outside the selection.
	photos := fr.newNode(root, "Photos", drive.NodeTypeFolder)
	fr.putRemoteFile(t, photos, "keep.jpg", []byte("keep"))
	fr.putRemoteFile(t, root, "skip.bin", []byte("skip"))

	res, err := newTestEngine(t, fr, local, "", func(o *Options) {
		o.Mode = ModeTwoWay
		o.Include = []string{"Photos"}
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Downloaded != 1 || res.LocalFolders != 1 {
		t.Fatalf("res = %+v", res)
	}
	if got := readLocal(t, filepath.Join(local, "Photos", "keep.jpg")); got != "keep" {
		t.Fatalf("content = %q", got)
	}
	if _, err := os.Stat(filepath.Join(local, "skip.bin")); err == nil {
		t.Fatal("file outside the selection was downloaded")
	}
}

func TestSelectiveSyncKeepsUnselectedRemoteData(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"keep.txt": "k", "other.txt": "o"})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")

	// First run syncs everything.
	if _, err := newTestEngine(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	// Narrowing the selection must not delete what fell out of it, even with
	// remote deletion enabled.
	res, err := newTestEngine(t, fr, local, statePath, func(o *Options) {
		o.Include = []string{"keep.txt"}
		o.DeleteRemote = true
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if res.Deleted != 0 || len(fr.trashed) != 0 {
		t.Fatalf("selective sync trashed remote data: %+v", res)
	}
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, []string{"keep.txt", "other.txt"}) {
		t.Fatalf("remote = %v, want both files kept", got)
	}
	// The dropped entry is forgotten, so narrowing then widening re-adopts.
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, known := idx.Entries["other.txt"]; known {
		t.Fatalf("unselected entry still indexed: %v", idx.Entries)
	}
}

func TestSelectiveSyncWideningDoesNotDuplicate(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "a", "b.txt": "b"})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")

	if _, err := newTestEngine(t, fr, local, statePath, func(o *Options) {
		o.Include = []string{"a.txt"}
	}).Run(context.Background()); err != nil {
		t.Fatalf("narrow Run: %v", err)
	}
	// Widening re-uploads b.txt once and leaves a.txt alone.
	res, err := newTestEngine(t, fr, local, statePath, func(o *Options) {
		o.Include = []string{"*.txt"}
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("wide Run: %v", err)
	}
	if res.Uploaded != 1 {
		t.Fatalf("res = %+v", res)
	}
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, []string{"a.txt", "b.txt"}) {
		t.Fatalf("remote = %v", got)
	}
}

func TestSelectiveSyncEmptySelectionIsNoOp(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "a"})
	fr := newFakeRemote(rootNode())
	res, err := newTestEngine(t, fr, local, "", func(o *Options) {
		o.Include = []string{"nothing/here"}
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Pending() != 0 {
		t.Fatalf("res = %+v", res)
	}
	if got := fr.remotePaths(t, rootNode()); len(got) != 0 {
		t.Fatalf("remote = %v", got)
	}
}

func TestSelectiveSyncIncludeAndExcludeTogether(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{
		"Photos/a.jpg":     "photo",
		"Photos/cache.tmp": "tmp",
		"Photos/tmp/b.jpg": "tmp dir",
		"Videos/v.mp4":     "video",
	})
	fr := newFakeRemote(rootNode())
	_, err := newTestEngine(t, fr, local, "", func(o *Options) {
		o.Include = []string{"Photos"}
		o.Exclude = []string{"*.tmp", "tmp/"}
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := []string{"Photos", "Photos/a.jpg"}
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, want) {
		t.Fatalf("remote = %v, want %v", got, want)
	}
	if strings.Contains(strings.Join(fr.remotePaths(t, rootNode()), ","), "tmp") {
		t.Fatal("excluded path leaked into the remote tree")
	}
}

func TestSkipFuncPruneContract(t *testing.T) {
	skip := SkipFunc([]string{"docs"}, []string{"node_modules/"})
	if !skip("vendor", true) || !skip("node_modules", true) {
		t.Fatal("SkipFunc must keep pruning directories outside Include and inside Exclude")
	}
	if skip("docs", true) || skip("docs/sub/a.txt", false) {
		t.Fatal("SkipFunc pruned included directories or files")
	}
}
