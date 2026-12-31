package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Contraculto/hadron/drive"
)

// seedSyncedPair runs one sync so both the index and the remote hold the tree.
func seedSyncedPair(t *testing.T, files map[string]string) (local, statePath string, fr *fakeRemote) {
	t.Helper()
	local = t.TempDir()
	writeTree(t, local, files)
	statePath = filepath.Join(t.TempDir(), "index.json")
	fr = newFakeRemote(rootNode())
	if _, err := newTestEngine(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("seed Run: %v", err)
	}
	return local, statePath, fr
}

// emptyDir removes every entry under dir, leaving the empty directory itself —
// the shape of an unmounted drive's leftover mountpoint.
func emptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
}

// An empty scan over a populated index is the signature of a vanished local
// tree: the run must be refused before it plans mass deletions.
func TestRunRefusesEmptyScanOverPopulatedIndex(t *testing.T) {
	local, statePath, fr := seedSyncedPair(t, map[string]string{"a.txt": "a", "docs/b.txt": "b"})
	emptyDir(t, local)

	e := newTestEngine(t, fr, local, statePath, func(o *Options) { o.DeleteRemote = true })
	if _, err := e.Run(context.Background()); !errors.Is(err, ErrEmptyScan) {
		t.Fatalf("Run err = %v, want ErrEmptyScan", err)
	}
	if len(fr.trashed) != 0 || len(fr.uploads) != 2 {
		t.Fatalf("refused run touched the remote: trashed=%v uploads=%v", fr.trashed, fr.uploads)
	}
	// The index survives untouched.
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Entries) != 3 {
		t.Fatalf("index = %v, want the 3 seeded entries", idx.Entries)
	}
	// Plan refuses too: a plan built from an empty scan would be all deletions.
	if _, err := e.Plan(context.Background()); !errors.Is(err, ErrEmptyScan) {
		t.Fatalf("Plan err = %v, want ErrEmptyScan", err)
	}
}

// AllowEmptyScan is the explicit override: the caller asserts the empty tree is
// real, so the deletions it opted into proceed.
func TestRunEmptyScanProceedsWithAllowEmptyScan(t *testing.T) {
	local, statePath, fr := seedSyncedPair(t, map[string]string{"a.txt": "a", "b.txt": "b"})
	emptyDir(t, local)

	res, err := newTestEngine(t, fr, local, statePath, func(o *Options) {
		o.DeleteRemote = true
		o.AllowEmptyScan = true
		o.AllowMassDeletion = true
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Deleted != 2 {
		t.Fatalf("res = %+v, want the 2 deletions the caller opted into", res)
	}
	if got := fr.remotePaths(t, rootNode()); len(got) != 0 {
		t.Fatalf("remote = %v, want empty", got)
	}
}

// A first run has an empty index, so an empty scan is just an empty folder.
func TestRunEmptyScanOnFirstRunProceeds(t *testing.T) {
	fr := newFakeRemote(rootNode())
	res, err := newTestEngine(t, fr, t.TempDir(), "", nil).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Pending() != 0 {
		t.Fatalf("res = %+v", res)
	}
}

// Deleting some — but not all — local files is an ordinary deletion run, not an
// empty scan.
func TestRunPartialLocalDeletionIsNotRefused(t *testing.T) {
	local, statePath, fr := seedSyncedPair(t, map[string]string{"keep.txt": "k", "gone.txt": "g"})
	if err := os.Remove(filepath.Join(local, "gone.txt")); err != nil {
		t.Fatal(err)
	}
	res, err := newTestEngine(t, fr, local, statePath, func(o *Options) { o.DeleteRemote = true }).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Deleted != 1 || !equalStrings(fr.trashed, []string{"gone.txt"}) {
		t.Fatalf("res = %+v, trashed = %v", res, fr.trashed)
	}
}

// An exclude-everything filter empties the planning view of the index along
// with the scan, so the guard must not trip: nothing is planned, the remote is
// untouched, and the excluded entries leave the index — the exclusion contract.
func TestRunExcludeEverythingIsNotAnEmptyScan(t *testing.T) {
	local, statePath, fr := seedSyncedPair(t, map[string]string{"a.txt": "a", "docs/b.txt": "b"})
	emptyDir(t, local)

	res, err := newTestEngine(t, fr, local, statePath, func(o *Options) {
		o.Exclude = []string{"*"}
		o.DeleteRemote = true
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Pending() != 0 {
		t.Fatalf("res = %+v", res)
	}
	if len(fr.trashed) != 0 {
		t.Fatalf("exclusion trashed remote data: %v", fr.trashed)
	}
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, []string{"a.txt", "docs", "docs/b.txt"}) {
		t.Fatalf("remote = %v, want everything kept", got)
	}
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Entries) != 0 {
		t.Fatalf("index = %v, want the excluded entries dropped", idx.Entries)
	}
}

// Server-supplied names that are dot segments or contain a path separator must
// never become local paths: the remote walk skips them, nothing is downloaded
// or written outside the sync root, and the skip is logged.
func TestRemoteNamesThatEscapeTheTreeAreSkipped(t *testing.T) {
	parent := t.TempDir()
	local := filepath.Join(parent, "sync")
	if err := os.Mkdir(local, 0o755); err != nil {
		t.Fatal(err)
	}

	fr := newFakeRemote(rootNode())
	root := rootNode()
	// A hostile (or corrupt) tree: a ".." folder with a child, plus names that
	// are dot segments or path separators.
	dotdot := fr.putRemoteFolder(t, root, "..")
	fr.putRemoteFile(t, dotdot, "evil.txt", []byte("escape"))
	fr.putRemoteFile(t, root, ".", []byte("dot"))
	fr.putRemoteFile(t, root, `a\b`, []byte("backslash"))
	fr.putRemoteFile(t, root, "ok.txt", []byte("fine"))

	var logs []string
	eng := newTwoWay(t, fr, local, "", func(o *Options) {
		o.Log = func(msg string) { logs = append(logs, msg) }
	})
	res, err := eng.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Downloaded != 1 || len(res.Failed) != 0 {
		t.Fatalf("res = %+v, want only ok.txt downloaded", res)
	}
	if got := readLocal(t, filepath.Join(local, "ok.txt")); got != "fine" {
		t.Fatalf("ok.txt = %q", got)
	}
	// Nothing escaped the sync root.
	if _, err := os.Stat(filepath.Join(parent, "evil.txt")); !os.IsNotExist(err) {
		t.Fatalf("evil.txt escaped the sync root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(local, `a\b`)); !os.IsNotExist(err) {
		t.Fatalf("backslash name was written: %v", err)
	}
	// The index recorded only the safe path.
	if got := itemRelsFromIndex(eng.Index()); !equalStrings(got, []string{"ok.txt"}) {
		t.Fatalf("index = %v, want only ok.txt", got)
	}
	// The skipped names were logged (%q-quoted).
	joined := strings.Join(logs, "\n")
	for _, want := range []string{`".."`, `"."`, `"a\\b"`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("logs %q do not mention %s", joined, want)
		}
	}
}

// itemRelsFromIndex returns the sorted relative paths of a set of entries.
func itemRelsFromIndex(entries map[string]Entry) []string {
	out := make([]string, 0, len(entries))
	for rel := range entries {
		out = append(out, rel)
	}
	sort.Strings(out)
	return out
}

// localPath is the last line of defense: any relative path that would escape
// LocalRoot is an error, never a write.
func TestLocalPathRejectsEscapes(t *testing.T) {
	root := t.TempDir()
	e := newTestEngine(t, newFakeRemote(rootNode()), root, "", nil)
	for _, rel := range []string{"../evil", "..", "a/../../b", "../../etc/passwd", "/etc/passwd"} {
		if _, err := e.localPath(rel); err == nil {
			t.Fatalf("localPath(%q) succeeded, want escape rejected", rel)
		}
	}
	for _, rel := range []string{"a.txt", "docs/b.txt", "a/../b.txt"} {
		p, err := e.localPath(rel)
		if err != nil {
			t.Fatalf("localPath(%q): %v", rel, err)
		}
		if !strings.HasPrefix(p, root+string(filepath.Separator)) {
			t.Fatalf("localPath(%q) = %q, outside %q", rel, p, root)
		}
	}
}

// seedUnsafeIndexedState builds the pre-upgrade state: a backslash-named file
// (legal on Linux) that an older version uploaded and indexed, present on both
// sides. The current remote walk refuses to list its name.
func seedUnsafeIndexedState(t *testing.T) (local, statePath string, fr *fakeRemote) {
	t.Helper()
	local = t.TempDir()
	writeTree(t, local, map[string]string{`a\b.txt`: "data", "ok.txt": "ok"})
	fr = newFakeRemote(rootNode())
	bad := fr.putRemoteFile(t, rootNode(), `a\b.txt`, []byte("data"))
	ok := fr.putRemoteFile(t, rootNode(), "ok.txt", []byte("ok"))
	statePath = filepath.Join(t.TempDir(), "index.json")
	entries := map[string]Entry{}
	for rel, n := range map[string]*drive.Node{`a\b.txt`: bad, "ok.txt": ok} {
		fi, err := os.Stat(filepath.Join(local, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		entries[rel] = entryForNode(n, fi.Size(), fi.ModTime().UnixNano())
	}
	seeded := &Index{path: statePath, dirty: true, Entries: entries}
	if err := seeded.Save(); err != nil {
		t.Fatal(err)
	}
	return local, statePath, fr
}

// Regression: an index entry whose name the remote walk refuses to list must
// be forgotten, never deleted — the remote node is skipped, not gone, so a
// "remote deleted" reading would destroy the user's local file.
func TestTwoWayUnsafeIndexedNameIsForgottenNotDeleted(t *testing.T) {
	local, statePath, fr := seedUnsafeIndexedState(t)
	var logs []string
	res, err := newTwoWay(t, fr, local, statePath, func(o *Options) {
		o.DeleteLocal = true
		o.DeleteRemote = true
		o.Log = func(m string) { logs = append(logs, m) }
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.DeletedLocal != 0 || res.Deleted != 0 {
		t.Fatalf("res = %+v, want no deletions", res)
	}
	if got := readLocal(t, filepath.Join(local, `a\b.txt`)); got != "data" {
		t.Fatalf("unsafe-named local file = %q, want it kept", got)
	}
	if len(fr.trashed) != 0 {
		t.Fatalf("trashed = %v, want none", fr.trashed)
	}
	if res.Pending() != 0 {
		t.Fatalf("res = %+v, want a no-op besides the forget", res)
	}
	// The unsafe entry is forgotten; the safe entry stays.
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, known := idx.Entries[`a\b.txt`]; known {
		t.Fatalf("unsafe entry still indexed: %v", idx.Entries)
	}
	if _, known := idx.Entries["ok.txt"]; !known {
		t.Fatalf("safe entry dropped: %v", idx.Entries)
	}
	if !strings.Contains(strings.Join(logs, "\n"), `"a\\b.txt"`) {
		t.Fatalf("logs %q do not mention the unsafe name", logs)
	}
}

// Mirror-up must not re-upload a name the remote walk refuses to list: the
// remote node still exists (skipped), so uploading would stack duplicates.
func TestMirrorUpUnsafeIndexedNameIsNotReuploaded(t *testing.T) {
	local, statePath, fr := seedUnsafeIndexedState(t)
	res, err := newTestEngine(t, fr, local, statePath, func(o *Options) {
		o.DeleteRemote = true
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Uploaded != 0 || res.Pending() != 0 {
		t.Fatalf("res = %+v, want a no-op", res)
	}
	if got := readLocal(t, filepath.Join(local, `a\b.txt`)); got != "data" {
		t.Fatalf("unsafe-named local file = %q, want it kept", got)
	}
	if len(fr.uploads) != 0 {
		t.Fatalf("uploads = %v, want none", fr.uploads)
	}
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, known := idx.Entries[`a\b.txt`]; known {
		t.Fatalf("unsafe entry still indexed: %v", idx.Entries)
	}
}

// A local file whose name the remote walk would refuse to list is never
// uploaded in the first place, so it can never become an index entry either.
func TestUnsafeLocalNameIsNeverUploaded(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{`a\b.txt`: "data", "ok.txt": "ok"})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")
	var logs []string
	res, err := newTestEngine(t, fr, local, statePath, func(o *Options) {
		o.Log = func(m string) { logs = append(logs, m) }
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Uploaded != 1 {
		t.Fatalf("res = %+v, want only ok.txt uploaded", res)
	}
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, []string{"ok.txt"}) {
		t.Fatalf("remote = %v", got)
	}
	if !strings.Contains(strings.Join(logs, "\n"), `"a\\b.txt"`) {
		t.Fatalf("logs %v do not mention the skipped name", logs)
	}
	// The next run does not stack a duplicate either.
	res, err = newTestEngine(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if res.Pending() != 0 || len(fr.uploads) != 1 {
		t.Fatalf("second run = %+v, uploads = %v", res, fr.uploads)
	}
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, known := idx.Entries[`a\b.txt`]; known {
		t.Fatalf("unsafe name was indexed: %v", idx.Entries)
	}
}

// A tree consisting only of unsafe-named files is not a vanished tree: the
// empty-scan guard sees the raw scan, and the run forgets the unsafe entries
// instead of refusing.
func TestRunOnlyUnsafeFilesIsNotAnEmptyScan(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{`a\b.txt`: "data"})
	fr := newFakeRemote(rootNode())
	bad := fr.putRemoteFile(t, rootNode(), `a\b.txt`, []byte("data"))
	statePath := filepath.Join(t.TempDir(), "index.json")
	fi, err := os.Stat(filepath.Join(local, `a\b.txt`))
	if err != nil {
		t.Fatal(err)
	}
	seeded := &Index{path: statePath, dirty: true, Entries: map[string]Entry{
		`a\b.txt`: entryForNode(bad, fi.Size(), fi.ModTime().UnixNano()),
	}}
	if err := seeded.Save(); err != nil {
		t.Fatal(err)
	}

	res, err := newTestEngine(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Pending() != 0 {
		t.Fatalf("res = %+v", res)
	}
	if got := readLocal(t, filepath.Join(local, `a\b.txt`)); got != "data" {
		t.Fatalf("local file = %q, want it kept", got)
	}
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Entries) != 0 {
		t.Fatalf("index = %v, want the unsafe entry forgotten", idx.Entries)
	}
}

// A local directory with an unsafe name is pruned with its whole subtree:
// nothing is uploaded, nothing is deleted, pre-upgrade index entries are
// forgotten, and safe siblings are unaffected.
func TestUnsafeDirectoryIsPrunedAndForgotten(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{`d\/ok.txt`: "nested", "ok.txt": "ok"})
	fr := newFakeRemote(rootNode())
	// Pre-upgrade state: the unsafe dir and its child were uploaded + indexed.
	badDir := fr.putRemoteFolder(t, rootNode(), `d\`)
	badFile := fr.putRemoteFile(t, badDir, "ok.txt", []byte("nested"))
	good := fr.putRemoteFile(t, rootNode(), "ok.txt", []byte("ok"))
	statePath := filepath.Join(t.TempDir(), "index.json")
	fi, err := os.Stat(filepath.Join(local, `d\/ok.txt`))
	if err != nil {
		t.Fatal(err)
	}
	fiOK, err := os.Stat(filepath.Join(local, "ok.txt"))
	if err != nil {
		t.Fatal(err)
	}
	seeded := &Index{path: statePath, dirty: true, Entries: map[string]Entry{
		`d\`:        {Kind: KindDir, LinkID: badDir.LinkID, RemoteName: badDir.Name},
		`d\/ok.txt`: entryForNode(badFile, fi.Size(), fi.ModTime().UnixNano()),
		"ok.txt":    entryForNode(good, fiOK.Size(), fiOK.ModTime().UnixNano()),
	}}
	if err := seeded.Save(); err != nil {
		t.Fatal(err)
	}

	res, err := newTwoWay(t, fr, local, statePath, func(o *Options) {
		o.DeleteLocal = true
		o.DeleteRemote = true
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.DeletedLocal != 0 || res.Deleted != 0 {
		t.Fatalf("res = %+v, want no deletions", res)
	}
	if got := readLocal(t, filepath.Join(local, `d\/ok.txt`)); got != "nested" {
		t.Fatalf("nested file = %q, want it kept", got)
	}
	if got := readLocal(t, filepath.Join(local, "ok.txt")); got != "ok" {
		t.Fatalf("safe sibling = %q, want it kept", got)
	}
	if len(fr.trashed) != 0 || len(fr.uploads) != 0 {
		t.Fatalf("trashed = %v, uploads = %v, want neither", fr.trashed, fr.uploads)
	}
	wantRemote := []string{`d\`, `d\/ok.txt`, "ok.txt"}
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, wantRemote) {
		t.Fatalf("remote = %v, want %v", got, wantRemote)
	}
	// Both unsafe entries are forgotten; the safe one stays.
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Entries) != 1 {
		t.Fatalf("index = %v, want only ok.txt", idx.Entries)
	}
	if _, known := idx.Entries["ok.txt"]; !known {
		t.Fatalf("safe entry dropped: %v", idx.Entries)
	}
}

// A foreign client renames an indexed node to an unsafe name: the remote walk
// can no longer list it, but the local file must survive — the node is
// unlistable, not deleted.
func TestTwoWayRemoteRenameToUnsafeKeepsLocalFile(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"report.txt": "data", "ok.txt": "ok"})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")
	var logs []string
	opts := func(o *Options) {
		o.DeleteLocal = true
		o.DeleteRemote = true
		o.Log = func(m string) { logs = append(logs, m) }
	}
	if _, err := newTwoWay(t, fr, local, statePath, opts).Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	logs = nil
	// A foreign client renames the node to a name the walk refuses to list.
	node := remoteFileByName(t, fr, rootNode(), "report.txt")
	fr.remoteRename(node, `evil\`)

	res, err := newTwoWay(t, fr, local, statePath, opts).Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if res.DeletedLocal != 0 || res.Deleted != 0 {
		t.Fatalf("res = %+v, want no deletions", res)
	}
	if got := readLocal(t, filepath.Join(local, "report.txt")); got != "data" {
		t.Fatalf("local file = %q, want it kept", got)
	}
	if len(fr.trashed) != 0 {
		t.Fatalf("trashed = %v, want none", fr.trashed)
	}
	// The entry is forgotten; the safe entry stays.
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, known := idx.Entries["report.txt"]; known {
		t.Fatalf("renamed entry still indexed: %v", idx.Entries)
	}
	if _, known := idx.Entries["ok.txt"]; !known {
		t.Fatalf("safe entry dropped: %v", idx.Entries)
	}
	// The skip and the forget were logged.
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, `"evil\\"`) || !strings.Contains(joined, "report.txt") {
		t.Fatalf("logs %q do not mention the rename and the forgotten entry", joined)
	}
}

// Mirror mode must not re-upload a file whose indexed remote node was renamed
// to an unsafe name: the node still exists (unlistable), so uploading would
// stack a duplicate.
func TestMirrorUpRemoteRenameToUnsafeDoesNotReupload(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"report.txt": "data", "ok.txt": "ok"})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")
	if _, err := newTestEngine(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	node := remoteFileByName(t, fr, rootNode(), "report.txt")
	fr.remoteRename(node, `evil\`)

	res, err := newTestEngine(t, fr, local, statePath, func(o *Options) {
		o.DeleteRemote = true
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if res.Uploaded != 0 {
		t.Fatalf("res = %+v, want no duplicate upload", res)
	}
	if len(fr.uploads) != 2 {
		t.Fatalf("uploads = %v, want only the first run's", fr.uploads)
	}
	if got := readLocal(t, filepath.Join(local, "report.txt")); got != "data" {
		t.Fatalf("local file = %q, want it kept", got)
	}
	if len(fr.trashed) != 0 {
		t.Fatalf("trashed = %v, want none", fr.trashed)
	}
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, known := idx.Entries["report.txt"]; known {
		t.Fatalf("renamed entry still indexed: %v", idx.Entries)
	}
}

// The rename-to-unsafe hole is not limited to top-level files: a folder
// renamed to an unsafe name takes its whole subtree out of the listing, and
// the children must survive too.
func TestTwoWayRemoteFolderRenameToUnsafeKeepsChildren(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"docs/report.txt": "data", "ok.txt": "ok"})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")
	opts := func(o *Options) {
		o.DeleteLocal = true
		o.DeleteRemote = true
	}
	if _, err := newTwoWay(t, fr, local, statePath, opts).Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	docs := remoteFileByName(t, fr, rootNode(), "docs")
	fr.remoteRename(docs, `evil\`)

	res, err := newTwoWay(t, fr, local, statePath, opts).Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if res.DeletedLocal != 0 || res.Deleted != 0 {
		t.Fatalf("res = %+v, want no deletions", res)
	}
	if got := readLocal(t, filepath.Join(local, "docs", "report.txt")); got != "data" {
		t.Fatalf("nested local file = %q, want it kept", got)
	}
	if len(fr.trashed) != 0 {
		t.Fatalf("trashed = %v, want none", fr.trashed)
	}
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, known := idx.Entries["docs/report.txt"]; known {
		t.Fatalf("renamed entry still indexed: %v", idx.Entries)
	}
}
