package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Contraculto/hadron/drive"
)

// newTwoWay builds a two-way engine over the fake remote.
func newTwoWay(t *testing.T, fr Remote, local, statePath string, mut func(*Options)) *Engine {
	t.Helper()
	return newTestEngine(t, fr, local, statePath, func(o *Options) {
		o.Mode = ModeTwoWay
		if mut != nil {
			mut(o)
		}
	})
}

// readLocal returns the file's content.
func readLocal(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

// remoteFileByName finds a listed remote node by name under parent.
func remoteFileByName(t *testing.T, fr *fakeRemote, parent *drive.Node, name string) *drive.Node {
	t.Helper()
	fr.mu.Lock()
	defer fr.mu.Unlock()
	for _, k := range fr.children[parent.LinkID] {
		if k.Name == name {
			return k
		}
	}
	return nil
}

func TestTwoWayDownloadsRemoteTree(t *testing.T) {
	local := t.TempDir()
	fr := newFakeRemote(rootNode())
	root := rootNode()

	// Another client created a folder with a file in it.
	docs := fr.newNode(root, "docs", drive.NodeTypeFolder)
	fr.putRemoteFile(t, docs, "remote.txt", []byte("from drive"))

	res, err := newTwoWay(t, fr, local, "", nil).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.LocalFolders != 1 || res.Downloaded != 1 {
		t.Fatalf("res = %+v", res)
	}
	if got := readLocal(t, filepath.Join(local, "docs", "remote.txt")); got != "from drive" {
		t.Fatalf("content = %q", got)
	}
}

func TestTwoWayPullsRemoteRevision(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "v1"})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")

	if _, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	// Another client edits the file.
	node := remoteFileByName(t, fr, rootNode(), "a.txt")
	fr.putRemoteRevision(t, node, []byte("v2 from drive"))

	res, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if res.Downloaded != 1 || res.Uploaded != 0 || res.Revised != 0 {
		t.Fatalf("res = %+v", res)
	}
	if got := readLocal(t, filepath.Join(local, "a.txt")); got != "v2 from drive" {
		t.Fatalf("content = %q, want the remote revision", got)
	}
}

func TestTwoWayFollowsRemoteRename(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"old.txt": "hello"})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")

	if _, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	fr.remoteRename(remoteFileByName(t, fr, rootNode(), "old.txt"), "renamed.txt")

	res, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if res.Moved != 1 {
		t.Fatalf("res = %+v", res)
	}
	if _, err := os.Stat(filepath.Join(local, "old.txt")); !os.IsNotExist(err) {
		t.Fatalf("old path still exists: %v", err)
	}
	if got := readLocal(t, filepath.Join(local, "renamed.txt")); got != "hello" {
		t.Fatalf("content = %q", got)
	}
	if res.Uploaded != 0 || res.Downloaded != 0 || res.Revised != 0 {
		t.Fatalf("rename caused transfers: %+v", res)
	}
	// The next run must see the moved file as unchanged: recording the remote
	// stored size or a zero mtime made it re-upload as a revision.
	if res2, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("third Run: %v", err)
	} else if res2.Pending() != 0 || res2.Revised != 0 {
		t.Fatalf("rename caused a follow-up transfer: %+v", res2)
	}
}

func TestTwoWayRemoteDelete(t *testing.T) {
	for _, tc := range []struct {
		name       string
		deleteLoc  bool
		wantLocal  bool
		wantDelete int
	}{
		{name: "kept by default", deleteLoc: false, wantLocal: true},
		{name: "deleted when enabled", deleteLoc: true, wantLocal: false, wantDelete: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local := t.TempDir()
			writeTree(t, local, map[string]string{"gone.txt": "x", "keep.txt": "y"})
			fr := newFakeRemote(rootNode())
			statePath := filepath.Join(t.TempDir(), "index.json")
			opts := func(o *Options) { o.DeleteLocal = tc.deleteLoc }

			if _, err := newTwoWay(t, fr, local, statePath, opts).Run(context.Background()); err != nil {
				t.Fatalf("first Run: %v", err)
			}
			fr.remoteTrash(t, remoteFileByName(t, fr, rootNode(), "gone.txt"))

			res, err := newTwoWay(t, fr, local, statePath, opts).Run(context.Background())
			if err != nil {
				t.Fatalf("second Run: %v", err)
			}
			if res.DeletedLocal != tc.wantDelete {
				t.Fatalf("deleted local = %d, want %d (%+v)", res.DeletedLocal, tc.wantDelete, res)
			}
			_, err = os.Stat(filepath.Join(local, "gone.txt"))
			if tc.wantLocal && err != nil {
				t.Fatalf("local file should have been kept: %v", err)
			}
			if !tc.wantLocal && !os.IsNotExist(err) {
				t.Fatalf("local file should have been deleted: %v", err)
			}
			// Either way the run after that is a no-op: no resurrection.
			res2, err := newTwoWay(t, fr, local, statePath, opts).Run(context.Background())
			if err != nil {
				t.Fatalf("third Run: %v", err)
			}
			if res2.Pending() != 0 {
				t.Fatalf("third run did work: %+v", res2)
			}
			if !tc.wantLocal {
				if got := fr.remotePaths(t, rootNode()); !equalStrings(got, []string{"keep.txt"}) {
					t.Fatalf("remote = %v", got)
				}
			}
		})
	}
}

func TestTwoWayConflictKeepsBoth(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "local version"})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")

	if _, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	// Both sides change.
	fr.putRemoteRevision(t, remoteFileByName(t, fr, rootNode(), "a.txt"), []byte("remote version"))
	if err := os.WriteFile(filepath.Join(local, "a.txt"), []byte("local edit"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(local, "a.txt"), time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}

	res, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if len(res.Conflicts) != 1 || res.Conflicts[0].Rel != "a.txt" {
		t.Fatalf("conflicts = %+v", res.Conflicts)
	}
	if res.Downloaded != 1 {
		t.Fatalf("res = %+v, want one conflict-copy download", res)
	}
	if got := readLocal(t, filepath.Join(local, "a.txt")); got != "local edit" {
		t.Fatalf("local file changed: %q", got)
	}
	entries, err := os.ReadDir(local)
	if err != nil {
		t.Fatal(err)
	}
	var copies []string
	for _, e := range entries {
		if strings.Contains(e.Name(), "(conflict ") {
			copies = append(copies, e.Name())
		}
	}
	if len(copies) != 1 {
		t.Fatalf("conflict copies = %v", copies)
	}
	if got := readLocal(t, filepath.Join(local, copies[0])); got != "remote version" {
		t.Fatalf("conflict copy content = %q", got)
	}

	// The conflict run already uploaded the copy and settled the base path as a
	// revision, so subsequent runs are pure no-ops with zero new copies.
	res2, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("third Run: %v", err)
	}
	if res2.Pending() != 0 || len(res2.Conflicts) != 0 || res2.Uploaded != 0 || res2.Revised != 0 {
		t.Fatalf("third run = %+v, want a settled no-op", res2)
	}
	if len(fr.uploads) != 2 || len(fr.revisions) != 1 {
		t.Fatalf("uploads = %v, revisions = %v, want 2 uploads total and 1 revision", fr.uploads, fr.revisions)
	}
	baseNode := remoteFileByName(t, fr, rootNode(), "a.txt")
	fr.mu.Lock()
	gotBase := string(fr.content[baseNode.LinkID])
	fr.mu.Unlock()
	if gotBase != "local edit" {
		t.Fatalf("remote base content = %q, want local edit", gotBase)
	}
}

func TestTwoWayNeverOverwritesWithoutIndex(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "only local"})
	fr := newFakeRemote(rootNode())
	fr.putRemoteFile(t, rootNode(), "a.txt", []byte("only remote"))

	// No index at all (fresh state): the two files are independent.
	res, err := newTwoWay(t, fr, local, "", nil).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Conflicts) != 1 {
		t.Fatalf("res = %+v, want a conflict", res)
	}
	if got := readLocal(t, filepath.Join(local, "a.txt")); got != "only local" {
		t.Fatalf("local file was overwritten: %q", got)
	}
}

func TestTwoWayIsIdempotent(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{
		"a.txt":        "alpha",
		"docs/b.txt":   "beta",
		"docs/c/d.txt": "gamma",
	})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")

	first, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("first Run: %v", err)
	}
	if first.Pending() == 0 {
		t.Fatalf("first run did nothing: %+v", first)
	}
	second, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if second.Pending() != 0 || len(second.Conflicts) != 0 {
		t.Fatalf("second run = %+v, want a no-op", second)
	}
	if second.Unchanged != 3 {
		t.Fatalf("unchanged = %d, want 3", second.Unchanged)
	}
	// And nothing was downloaded either.
	if len(fr.downloads) != 0 {
		t.Fatalf("downloads = %v", fr.downloads)
	}
}

func TestTwoWayRoundTripsRemoteAndLocal(t *testing.T) {
	local := t.TempDir()
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")

	// Remote → local.
	fr.putRemoteFile(t, rootNode(), "from-drive.txt", []byte("remote"))
	if _, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if got := readLocal(t, filepath.Join(local, "from-drive.txt")); got != "remote" {
		t.Fatalf("content = %q", got)
	}

	// Local → remote.
	writeTree(t, local, map[string]string{"from-local.txt": "local"})
	res, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	if res.Uploaded != 1 {
		t.Fatalf("res = %+v", res)
	}
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, []string{"from-drive.txt", "from-local.txt"}) {
		t.Fatalf("remote = %v", got)
	}
}
