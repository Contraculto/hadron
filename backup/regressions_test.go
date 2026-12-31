package backup

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/Contraculto/hadron/drive"
)

func TestIncludeBaseGlobFindsNestedMatchesEndToEnd(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{
		"top.jpg":                "top",
		"Photos/nested.jpg":      "nested",
		"Photos/raw/deep.jpg":    "deep",
		"Photos/raw/note.txt":    "note",
		"Photos/skip.tmp":        "tmp",
		"Other/deeper/photo.jpg": "other-photo",
		"Other/deeper/readme.md": "readme",
	})
	fr := newFakeRemote(rootNode())
	res, err := newTestEngine(t, fr, local, "", func(o *Options) {
		o.Include = []string{"*.jpg"}
		o.Exclude = []string{"*.tmp"}
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Uploaded != 4 || len(fr.uploads) != 4 {
		t.Fatalf("uploaded = %d (%v), res = %+v", res.Uploaded, fr.uploads, res)
	}
	wantPaths := []string{
		"Other", "Other/deeper", "Other/deeper/photo.jpg",
		"Photos", "Photos/nested.jpg", "Photos/raw", "Photos/raw/deep.jpg", "top.jpg",
	}
	if gotPaths := fr.remotePaths(t, rootNode()); !equalStrings(gotPaths, wantPaths) {
		t.Fatalf("remote paths = %v, want %v", gotPaths, wantPaths)
	}
}

func TestFailedLocalMoveKeepsSourceIndexAndWritesNoTargetIndex(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "alpha"})
	statePath := filepath.Join(t.TempDir(), "index.json")
	fr := newFakeRemote(rootNode())
	seed := newTwoWay(t, fr, local, statePath, nil)
	if _, err := seed.Run(context.Background()); err != nil {
		t.Fatalf("seed Run: %v", err)
	}
	node := remoteFileByName(t, fr, rootNode(), "a.txt")
	fr.remoteRename(node, "b.txt")

	// Occupy b.txt after planning, so os.Rename is never reached and Run's
	// target-exists branch records the per-path failure.
	e := newTwoWay(t, fr, local, statePath, func(o *Options) {
		o.Preflight = func(int64) error {
			return os.WriteFile(filepath.Join(local, "b.txt"), []byte("occupant"), 0o644)
		}
	})
	// Preflight only runs when uploads or revisions exceed zero bytes; force a
	// tiny upload alongside the move so the hook creates the target.
	writeTree(t, local, map[string]string{"extra.txt": "x"})
	res, err := e.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Failed) == 0 || res.Moved != 0 {
		t.Fatalf("expected failed move, got res = %+v", res)
	}
	entries := e.Index()
	entA, okA := entries["a.txt"]
	if !okA || entA.LinkID != node.LinkID {
		t.Fatalf("in-memory index lost a.txt: %+v", entries)
	}
	if _, okB := entries["b.txt"]; okB {
		t.Fatalf("in-memory index gained bogus b.txt: %+v", entries)
	}
	reloaded, err := LoadIndex(statePath)
	if err != nil {
		t.Fatalf("LoadIndex: %v", err)
	}
	if got, ok := reloaded.Entries["a.txt"]; !ok || got.LinkID != node.LinkID {
		t.Fatalf("persisted index lost a.txt: %+v", reloaded.Entries)
	}
	if _, ok := reloaded.Entries["b.txt"]; ok {
		t.Fatalf("persisted index gained b.txt: %+v", reloaded.Entries)
	}
	if got := readLocal(t, filepath.Join(local, "a.txt")); got != "alpha" {
		t.Fatalf("a.txt content = %q", got)
	}
	if got := readLocal(t, filepath.Join(local, "b.txt")); got != "occupant" {
		t.Fatalf("b.txt content = %q", got)
	}
}

func TestFailedRenameSyscallLeavesSourceIndexIntact(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "alpha"})
	statePath := filepath.Join(t.TempDir(), "index.json")
	fr := newFakeRemote(rootNode())
	if _, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	node := remoteFileByName(t, fr, rootNode(), "a.txt")
	fr.remoteRename(node, "b.txt")

	removed := false
	e := newTwoWay(t, fr, local, statePath, func(o *Options) {
		o.Progress = func(p Progress) {
			if p.Phase == PhaseRunning && p.Current == "b.txt" && !removed {
				removed = true
				_ = os.Remove(filepath.Join(local, "a.txt"))
			}
		}
	})
	res, err := e.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !removed || res.Moved != 0 || len(res.Failed) == 0 {
		t.Fatalf("expected os.Rename failure, removed=%v res=%+v", removed, res)
	}
	if ent, ok := e.Index()["a.txt"]; !ok || ent.LinkID != node.LinkID {
		t.Fatalf("in-memory index lost a.txt: %+v", e.Index())
	}
	if _, ok := e.Index()["b.txt"]; ok {
		t.Fatalf("in-memory index gained b.txt: %+v", e.Index())
	}
	persisted, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if ent, ok := persisted.Entries["a.txt"]; !ok || ent.LinkID != node.LinkID {
		t.Fatalf("persisted index lost a.txt: %+v", persisted.Entries)
	}
	if _, ok := persisted.Entries["b.txt"]; ok {
		t.Fatalf("persisted index gained b.txt: %+v", persisted.Entries)
	}
}

func TestTwoWayRemoteRenameAndEditDownloadsFreshContent(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "v1"})
	statePath := filepath.Join(t.TempDir(), "index.json")
	fr := newFakeRemote(rootNode())
	if _, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("seed Run: %v", err)
	}
	node := remoteFileByName(t, fr, rootNode(), "a.txt")
	fr.remoteRename(node, "b.txt")
	fr.putRemoteRevision(t, node, []byte("v2 remote content"))

	res, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Moved != 1 || res.Downloaded != 1 || len(res.Failed) != 0 {
		t.Fatalf("res = %+v, want 1 move and 1 download", res)
	}
	if _, err := os.Stat(filepath.Join(local, "a.txt")); !os.IsNotExist(err) {
		t.Fatalf("a.txt still on disk: %v", err)
	}
	if got := readLocal(t, filepath.Join(local, "b.txt")); got != "v2 remote content" {
		t.Fatalf("b.txt content = %q", got)
	}
	e := newTwoWay(t, fr, local, statePath, nil)
	entries := e.Index()
	if _, ok := entries["a.txt"]; ok {
		t.Fatalf("a.txt still indexed: %+v", entries)
	}
	entB, ok := entries["b.txt"]
	if !ok || entB.LinkID != node.LinkID || entB.RemoteRev != node.RevisionID || entB.Size != int64(len("v2 remote content")) {
		t.Fatalf("b.txt index = %+v (ok=%v), node rev %s", entB, ok, node.RevisionID)
	}
	fi, err := os.Stat(filepath.Join(local, "b.txt"))
	if err != nil || entB.ModTime != fi.ModTime().UnixNano() {
		t.Fatalf("b.txt index mtime = %d, disk mtime = %v (stat err=%v)", entB.ModTime, fi, err)
	}
	reloaded, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reloaded.Entries["a.txt"]; ok || reloaded.Entries["b.txt"].RemoteRev != node.RevisionID {
		t.Fatalf("persisted index after move+edit = %+v", reloaded.Entries)
	}
	plan, err := e.Plan(context.Background())
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if plan.Pending() != 0 {
		t.Fatalf("next Plan Pending = %d, want 0: %+v", plan.Pending(), plan)
	}
}

func TestInternalArtifactsAndIndexInsideRootAreNeverSynced(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{
		"a.txt":                      "a",
		".hadron-download-crash":     "partial",
		".hadron-spool-crash":        "spool",
		".index-123.tmp":             "tmp-index",
		"nested/.hadron-spool-dir/x": "nested",
		"nested/.index-9.tmp":        "nested-index",
	})
	statePath := filepath.Join(local, "sync-index.json")
	fr := newFakeRemote(rootNode())
	fr.putRemoteFile(t, rootNode(), ".hadron-spool-remote-stale", []byte("remote leftover"))

	res1, err := newTestEngine(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("Run 1: %v", err)
	}
	if res1.Uploaded != 1 {
		t.Fatalf("Run 1 uploaded = %d, want 1", res1.Uploaded)
	}
	res2, err := newTestEngine(t, fr, local, statePath, func(o *Options) {
		o.DeleteRemote = true
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run 2: %v", err)
	}
	if res2.Pending() != 0 || len(res2.Conflicts) != 0 {
		t.Fatalf("Run 2 pending = %+v, want clean run", res2)
	}
	wantRemote := []string{"a.txt", ".hadron-spool-remote-stale", "nested"}
	sort.Strings(wantRemote)
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, wantRemote) {
		t.Fatalf("remote paths = %v, want %v", got, wantRemote)
	}
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Entries) != 2 || idx.Entries["a.txt"].Kind != KindFile || idx.Entries["nested"].Kind != KindDir {
		t.Fatalf("index entries = %+v, want only a.txt and the nested dir", idx.Entries)
	}
}

func TestOnlyInternalArtifactsInIndexDoesNotTripEmptyScanGuard(t *testing.T) {
	local := t.TempDir()
	statePath := filepath.Join(local, "sync-index.json")
	seed := &Index{path: statePath, dirty: true, Entries: map[string]Entry{
		"sync-index.json":      {Kind: KindFile, LinkID: "self"},
		".hadron-spool-left":   {Kind: KindFile, LinkID: "spool"},
		".hadron-download-old": {Kind: KindFile, LinkID: "dl"},
	}}
	if err := seed.Save(); err != nil {
		t.Fatal(err)
	}
	fr := newFakeRemote(rootNode())
	fr.putRemoteFile(t, rootNode(), ".hadron-spool-remote", []byte("keep me"))
	res, err := newTestEngine(t, fr, local, statePath, func(o *Options) { o.DeleteRemote = true }).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Deleted != 0 || len(fr.trashed) != 0 {
		t.Fatalf("remote internal artifact trashed: %+v", res)
	}
	idx, err := LoadIndex(statePath)
	if err != nil || len(idx.Entries) != 0 {
		t.Fatalf("dropped index entries = %+v err=%v", idx.Entries, err)
	}
}

type uploadOptSpy struct {
	*fakeRemote
	optCounts []int
}

func (s *uploadOptSpy) Upload(ctx context.Context, parent *drive.Node, name string, r io.Reader, opts ...drive.TransferOption) (*drive.Node, error) {
	s.optCounts = append(s.optCounts, len(opts))
	return s.fakeRemote.Upload(ctx, parent, name, r, opts...)
}

func TestUploadSpoolOptionWiringAndArtifactFilter(t *testing.T) {
	var counts []int
	for _, spool := range []string{"", t.TempDir()} {
		local := t.TempDir()
		writeTree(t, local, map[string]string{"a.bin": "abc"})
		spy := &uploadOptSpy{fakeRemote: newFakeRemote(rootNode())}
		e := newTestEngine(t, spy, local, "", func(o *Options) { o.SpoolDir = spool })
		if _, err := e.Run(context.Background()); err != nil {
			t.Fatalf("Run (spool=%q): %v", spool, err)
		}
		counts = append(counts, spy.optCounts...)
	}
	// Each upload gets WithProgress and WithModificationTime, plus WithSpoolDir
	// when SpoolDir is set.
	if len(counts) != 2 || counts[0] != 2 || counts[1] != 3 {
		t.Fatalf("Upload option counts = %v, want [2 3]", counts)
	}
	f := newPathFilter(nil, nil)
	for _, rel := range []string{".hadron-spool-abc", ".hadron-download-1", ".index-x.tmp", "dir/.hadron-spool-y"} {
		if !f.skip(rel, false) {
			t.Fatalf("skip(%q) = false", rel)
		}
	}
	for _, rel := range []string{"normal.txt", ".hadron-file", "index-1.tmp", ".index"} {
		if f.skip(rel, false) {
			t.Fatalf("normal user file %q was skipped", rel)
		}
	}
}

func TestTwoWaySymlinkedLocalDirNeverEscapesRoot(t *testing.T) {
	local := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(local, "sub")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	root := rootNode()
	fr := newFakeRemote(root)
	sub := fr.putRemoteFolder(t, root, "sub")
	fr.putRemoteFile(t, sub, "escaped.txt", []byte("escaped payload"))
	statePath := filepath.Join(t.TempDir(), "index.json")

	res, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Failed) == 0 || res.Downloaded != 0 {
		t.Fatalf("expected symlink failures, res = %+v", res)
	}
	if _, err := os.Stat(filepath.Join(outside, "escaped.txt")); !os.IsNotExist(err) {
		t.Fatalf("file written outside root through symlink: err=%v", err)
	}
	fi, err := os.Lstat(filepath.Join(local, "sub"))
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("local symlink was replaced: fi=%v err=%v", fi, err)
	}
}

func TestLocalMoveIntoSymlinkedParentFailsWithoutMoving(t *testing.T) {
	local := t.TempDir()
	outside := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "alpha"})
	statePath := filepath.Join(t.TempDir(), "index.json")
	root := rootNode()
	fr := newFakeRemote(root)
	if _, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("seed Run: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(local, "sub")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	sub := fr.putRemoteFolder(t, root, "sub")
	node := remoteFileByName(t, fr, root, "a.txt")
	fr.mu.Lock()
	for i, k := range fr.children[root.LinkID] {
		if k.LinkID == node.LinkID {
			fr.children[root.LinkID] = append(fr.children[root.LinkID][:i], fr.children[root.LinkID][i+1:]...)
			break
		}
	}
	fr.children[sub.LinkID] = append(fr.children[sub.LinkID], node)
	node.ParentLinkID = sub.LinkID
	node.Name = "moved.txt"
	fr.mu.Unlock()

	res, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Moved != 0 || len(res.Failed) == 0 {
		t.Fatalf("expected move failure, res = %+v", res)
	}
	if got := readLocal(t, filepath.Join(local, "a.txt")); got != "alpha" {
		t.Fatalf("a.txt = %q", got)
	}
	if _, err := os.Stat(filepath.Join(outside, "moved.txt")); !os.IsNotExist(err) {
		t.Fatalf("moved outside root: %v", err)
	}
	entries, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := entries.Entries["a.txt"]; !ok {
		t.Fatalf("index lost a.txt: %+v", entries.Entries)
	}
	if _, ok := entries.Entries["sub/moved.txt"]; ok {
		t.Fatalf("index recorded escaped target: %+v", entries.Entries)
	}
}

func TestMountCoversCleansTrailingSeparators(t *testing.T) {
	if !mountCovers("/mnt/disk/a/", "/mnt/disk/") || mountCovers("/mnt/disk2/a", "/mnt/disk/") {
		t.Fatal("mountCovers mishandled trailing separators")
	}
}

func TestEnsureLocalDirAndLocalPathRejectNonDirsAndSymlinkComponents(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"plain/file.txt": "x"})
	e := newTestEngine(t, newFakeRemote(rootNode()), root, "", nil)
	if err := e.ensureLocalDir("a/b/c"); err != nil {
		t.Fatalf("ensure nested dir: %v", err)
	}
	if err := e.ensureLocalDir(""); err != nil {
		t.Fatalf("ensure root: %v", err)
	}
	if err := e.ensureLocalDir("plain/file.txt/sub"); err == nil {
		t.Fatal("expected non-directory component error")
	}
	if err := e.ensureLocalDir("../escape"); err == nil {
		t.Fatal("expected escape error")
	}
	if err := os.Mkdir(filepath.Join(root, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "linkdir")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := e.ensureLocalDir("linkdir/child"); err == nil {
		t.Fatal("ensureLocalDir followed symlink")
	}
	if _, err := e.localPath("linkdir/child/file.txt"); err == nil {
		t.Fatal("localPath allowed symlink parent")
	}
	if _, err := e.localPath("missing/child/file.txt"); err != nil {
		t.Fatalf("localPath for not-yet-created parents failed: %v", err)
	}
}
