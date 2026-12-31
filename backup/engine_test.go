package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/drive"
)

func TestRunFirstSyncThenNoOp(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{
		"a.txt":        "hello",
		"docs/b.txt":   "hi",
		"docs/c/d.txt": "deep",
	})
	statePath := filepath.Join(t.TempDir(), "index.json")
	fr := newFakeRemote(rootNode())
	e := newTestEngine(t, fr, local, statePath, nil)

	res, err := e.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Folders != 2 || res.Uploaded != 3 || res.Revised != 0 || res.Deleted != 0 {
		t.Fatalf("first run = %+v", res)
	}
	if res.Bytes != int64(len("hello")+len("hi")+len("deep")) {
		t.Fatalf("bytes = %d", res.Bytes)
	}
	want := []string{"a.txt", "docs", "docs/b.txt", "docs/c", "docs/c/d.txt"}
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, want) {
		t.Fatalf("remote = %v, want %v", got, want)
	}

	// The index must be on disk and complete.
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatalf("LoadIndex: %v", err)
	}
	if len(idx.Entries) != 5 {
		t.Fatalf("index entries = %d, want 5", len(idx.Entries))
	}

	// Second run in a fresh engine: nothing to do.
	e2 := newTestEngine(t, fr, local, statePath, nil)
	res2, err := e2.Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if res2.Pending() != 0 {
		t.Fatalf("second run did work: %+v", res2)
	}
	if res2.Unchanged != 3 {
		t.Fatalf("unchanged = %d, want 3", res2.Unchanged)
	}
	if len(fr.uploads) != 3 || len(fr.created) != 2 {
		t.Fatalf("second run called the remote: uploads=%v created=%v", fr.uploads, fr.created)
	}
}

func TestRunIsNoOpWhenListedSizeDiffersFromUploadSize(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "hello"})
	statePath := filepath.Join(t.TempDir(), "index.json")
	fr := newFakeRemote(rootNode())
	// Proton reports stored (encrypted) block bytes in listings, which never
	// equal what Upload returned. The engine must still see the remote as
	// unchanged on the next run.
	fr.listedSizeDelta = 74

	e := newTestEngine(t, fr, local, statePath, nil)
	if _, err := e.Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	res, err := newTestEngine(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if res.Pending() != 0 || len(res.Conflicts) != 0 {
		t.Fatalf("second run = %+v, want a no-op", res)
	}
}

func TestRunRevisionsOnLocalChange(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "one"})
	statePath := filepath.Join(t.TempDir(), "index.json")
	fr := newFakeRemote(rootNode())

	if _, err := newTestEngine(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}

	// Rewrite with different content and a later mtime.
	p := filepath.Join(local, "a.txt")
	if err := os.WriteFile(p, []byte("one and more"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := newTestEngine(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if res.Revised != 1 || res.Uploaded != 0 {
		t.Fatalf("res = %+v", res)
	}
	if len(fr.revisions) != 1 || fr.revisions[0] != "a.txt" {
		t.Fatalf("revisions = %v", fr.revisions)
	}
	if len(fr.uploads) != 1 {
		t.Fatalf("uploads = %v, want only the first run's", fr.uploads)
	}
}

func TestRunKeepsRemoteDeletionWhenDisabled(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"keep.txt": "k", "gone.txt": "g"})
	statePath := filepath.Join(t.TempDir(), "index.json")
	fr := newFakeRemote(rootNode())

	if _, err := newTestEngine(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	if err := os.Remove(filepath.Join(local, "gone.txt")); err != nil {
		t.Fatal(err)
	}

	// Default: forget the file, leave the remote copy alone.
	res, err := newTestEngine(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if res.Deleted != 0 || len(fr.trashed) != 0 {
		t.Fatalf("deleted %d, trashed %v", res.Deleted, fr.trashed)
	}
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, []string{"gone.txt", "keep.txt"}) {
		t.Fatalf("remote = %v, want both files kept", got)
	}
	// A third run with DeleteRemote enabled must not touch it either: the
	// entry was forgotten, and unknown remote data is never deleted.
	res, err = newTestEngine(t, fr, local, statePath, func(o *Options) { o.DeleteRemote = true }).Run(context.Background())
	if err != nil {
		t.Fatalf("third Run: %v", err)
	}
	if res.Deleted != 0 || len(fr.trashed) != 0 {
		t.Fatalf("forgotten entry was still trashed: %v", fr.trashed)
	}
}

func TestRunDeleteRemoteTrashesKnownDeletedFile(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"keep.txt": "k", "gone.txt": "g"})
	statePath := filepath.Join(t.TempDir(), "index.json")
	fr := newFakeRemote(rootNode())
	opts := func(o *Options) { o.DeleteRemote = true }

	if _, err := newTestEngine(t, fr, local, statePath, opts).Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	if err := os.Remove(filepath.Join(local, "gone.txt")); err != nil {
		t.Fatal(err)
	}

	res, err := newTestEngine(t, fr, local, statePath, opts).Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if res.Deleted != 1 {
		t.Fatalf("deleted = %d, want 1", res.Deleted)
	}
	if !equalStrings(fr.trashed, []string{"gone.txt"}) {
		t.Fatalf("trashed = %v", fr.trashed)
	}
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, []string{"keep.txt"}) {
		t.Fatalf("remote = %v", got)
	}
}

func TestRunNeverDeletesUnknownRemoteFiles(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "a"})
	fr := newFakeRemote(rootNode())
	// A file uploaded from another client, not in the index.
	if _, err := fr.Upload(context.Background(), rootNode(), "stranger.txt", strings.NewReader("zzz")); err != nil {
		t.Fatal(err)
	}
	res, err := newTestEngine(t, fr, local, "", func(o *Options) { o.DeleteRemote = true }).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Deleted != 0 || len(fr.trashed) != 0 {
		t.Fatalf("deleted unknown data: %+v", res)
	}
}

func TestRunCollectsPerFileFailures(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"good.txt": "g", "bad.txt": "b", "worse.txt": "w"})
	fr := newFakeRemote(rootNode())
	fr.failOn["bad.txt"] = errors.New("boom")
	fr.failOn["worse.txt"] = errors.New("bang")

	res, err := newTestEngine(t, fr, local, "", nil).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Uploaded != 1 || len(res.Failed) != 2 {
		t.Fatalf("res = %+v", res)
	}
	if res.Failed[0].Rel != "bad.txt" || res.Failed[1].Rel != "worse.txt" {
		t.Fatalf("failures = %+v", res.Failed)
	}
}

func TestRunUnauthorizedAborts(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "a", "b.txt": "b"})
	fr := newFakeRemote(rootNode())
	fr.unauthorized = true
	statePath := filepath.Join(t.TempDir(), "index.json")

	_, err := newTestEngine(t, fr, local, statePath, nil).Run(context.Background())
	if !api.Is(err, api.ErrUnauthorized) {
		t.Fatalf("err = %v, want unauthorized", err)
	}
}

func TestRunCancelKeepsCompletedWork(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "a", "b.txt": "b", "c.txt": "c"})
	statePath := filepath.Join(t.TempDir(), "index.json")
	fr := newFakeRemote(rootNode())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	fr.beforeUpload = func() {
		calls++
		if calls == 2 { // cancel before the second file
			cancel()
		}
	}

	_, err := newTestEngine(t, fr, local, statePath, nil).Run(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	idx, err := LoadIndex(statePath)
	if err != nil {
		t.Fatalf("LoadIndex: %v", err)
	}
	if _, ok := idx.Entries["a.txt"]; !ok {
		t.Fatalf("index lost completed file: %v", idx.Entries)
	}
	if _, ok := idx.Entries["b.txt"]; ok {
		t.Fatalf("index recorded an unfinished file: %v", idx.Entries)
	}
}

func TestPlanPerformsNoWrites(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"dir/a.txt": "a"})
	fr := newFakeRemote(rootNode())

	plan, err := newTestEngine(t, fr, local, "", nil).Plan(context.Background())
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if plan.Pending() != 2 {
		t.Fatalf("pending = %d, want 2", plan.Pending())
	}
	if len(fr.created) != 0 || len(fr.uploads) != 0 {
		t.Fatalf("Plan wrote to the remote: created=%v uploads=%v", fr.created, fr.uploads)
	}
}

func TestRunReportsProgressPhases(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"dir/a.txt": "a"})
	var phases []string
	var last Progress
	e := newTestEngine(t, newFakeRemote(rootNode()), local, "", func(o *Options) {
		o.Progress = func(p Progress) {
			if len(phases) == 0 || phases[len(phases)-1] != p.Phase {
				phases = append(phases, p.Phase)
			}
			last = p
		}
	})
	if _, err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := []string{PhaseScanning, PhaseListing, PhaseRunning, PhaseDone}
	if !equalStrings(phases, want) {
		t.Fatalf("phases = %v, want %v", phases, want)
	}
	if last.Done != 2 || last.Total != 2 {
		t.Fatalf("final progress = %+v", last)
	}
	if last.BytesTotal != 1 || last.BytesDone != 1 {
		t.Fatalf("final bytes = %+v", last)
	}
}

func TestRunReportsConflicts(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "local!"})
	statePath := filepath.Join(t.TempDir(), "index.json")
	fr := newFakeRemote(rootNode())

	// Seed a remote file and an index entry that says the remote had 5 bytes.
	n, err := fr.Upload(context.Background(), rootNode(), "a.txt", strings.NewReader("remote"))
	if err != nil {
		t.Fatal(err)
	}
	// The index says both sides had 6 bytes; the remote now has 9 (someone
	// else edited it) while the local file changed too.
	n.Size = 9
	seeded := &Index{
		path:    statePath,
		dirty:   true,
		Entries: map[string]Entry{"a.txt": {Kind: KindFile, LinkID: n.LinkID, Size: 6, ModTime: 1, RemoteSize: 6}},
	}
	if err := seeded.Save(); err != nil {
		t.Fatal(err)
	}

	res, err := newTestEngine(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Conflicts) != 1 || res.Conflicts[0].Rel != "a.txt" {
		t.Fatalf("conflicts = %+v", res.Conflicts)
	}
	// LocalWins: the local content wins, as a new revision.
	if res.Revised != 1 {
		t.Fatalf("revised = %d, want 1", res.Revised)
	}
}

func TestNewRejectsBadOptions(t *testing.T) {
	local := t.TempDir()
	good := Options{LocalRoot: local, Root: rootNode()}

	if _, err := New(nil, good); err == nil {
		t.Fatal("want error for nil remote")
	}
	bad := good
	bad.LocalRoot = ""
	if _, err := New(newFakeRemote(rootNode()), bad); err == nil {
		t.Fatal("want error for empty LocalRoot")
	}
	bad = good
	bad.Root = nil
	if _, err := New(newFakeRemote(rootNode()), bad); err == nil {
		t.Fatal("want error for missing Root")
	}
	bad = good
	bad.Root = &drive.Node{LinkID: "f", Type: drive.NodeTypeFile}
	if _, err := New(newFakeRemote(rootNode()), bad); err == nil {
		t.Fatal("want error for a file root")
	}
	if _, err := New(newFakeRemote(rootNode()), good); err != nil {
		t.Fatalf("valid options rejected: %v", err)
	}
}

func TestEngineDoesNotFollowSymlinksOutOfTree(t *testing.T) {
	local := t.TempDir()
	outside := t.TempDir()
	writeTree(t, outside, map[string]string{"secret.txt": "secret"})
	writeTree(t, local, map[string]string{"a.txt": "a"})
	if err := os.Symlink(outside, filepath.Join(local, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	fr := newFakeRemote(rootNode())
	res, err := newTestEngine(t, fr, local, "", nil).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Uploaded != 1 {
		t.Fatalf("uploaded = %d, want 1", res.Uploaded)
	}
	if got := fr.remotePaths(t, rootNode()); !equalStrings(got, []string{"a.txt"}) {
		t.Fatalf("remote = %v", got)
	}
}

func TestPreflightAbortLeavesBothSidesUntouched(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "hello"})
	statePath := filepath.Join(t.TempDir(), "index.json")
	fr := newFakeRemote(rootNode())

	var asked int64
	var calls int
	e := newTestEngine(t, fr, local, statePath, func(o *Options) {
		o.Preflight = func(need int64) error {
			calls++
			asked = need
			return errors.New("this run needs 5 B but only 0 B is left")
		}
	})

	_, err := e.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "only 0 B is left") {
		t.Fatalf("err = %v", err)
	}
	if calls != 1 {
		t.Fatalf("preflight calls = %d", calls)
	}
	if asked != int64(len("hello")) {
		t.Fatalf("preflight saw %d bytes, want %d", asked, len("hello"))
	}
	if len(fr.uploads) != 0 || len(fr.created) != 0 {
		t.Fatalf("aborted run wrote to the remote: uploads=%v created=%v", fr.uploads, fr.created)
	}
	if len(e.Index()) != 0 {
		t.Fatalf("aborted run touched the index: %v", e.Index())
	}
	if _, statErr := os.Stat(statePath); statErr == nil {
		t.Fatal("aborted run saved an index")
	}
}

func TestPreflightSkippedWhenNothingToUpload(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "hello"})
	statePath := filepath.Join(t.TempDir(), "index.json")
	fr := newFakeRemote(rootNode())

	e := newTestEngine(t, fr, local, statePath, nil)
	if _, err := e.Run(context.Background()); err != nil {
		t.Fatalf("first run: %v", err)
	}
	e2 := newTestEngine(t, fr, local, statePath, func(o *Options) {
		o.Preflight = func(int64) error {
			t.Fatal("preflight called for a run with no uploads")
			return nil
		}
	})
	if res, err := e2.Run(context.Background()); err != nil || res.Pending() != 0 {
		t.Fatalf("no-op run = %+v, %v", res, err)
	}
}

// TestRunUploadsFilesInParallel pins the restore-speed fix: with
// ParallelFiles set, independent files overlap instead of waiting for each
// file's several API round trips in sequence.
func TestRunUploadsFilesInParallel(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "a", "b.txt": "b", "c.txt": "c"})
	fr := newFakeRemote(rootNode())
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	fr.beforeUpload = func() {
		started <- struct{}{}
		<-release
	}
	done := make(chan error, 1)
	var res Result
	go func() {
		var err error
		res, err = newTestEngine(t, fr, local, "", func(o *Options) {
			o.ParallelFiles = 2
		}).Run(context.Background())
		done <- err
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			close(release)
			t.Fatalf("only %d upload(s) started concurrently; want 2", i)
		}
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not finish after releasing uploads")
	}
	if res.Uploaded != 3 || len(fr.uploads) != 3 {
		t.Fatalf("uploaded = %d / %v", res.Uploaded, fr.uploads)
	}
}

// TestExcludedRemoteFoldersArePrunedFromTheWalk pins that the remote walk
// skips excluded subtrees instead of listing every folder and filtering after
// the fact: on a dev tree with excluded .git/node_modules copies in Drive that
// was thousands of wasted List calls on every run.
func TestExcludedRemoteFoldersArePrunedFromTheWalk(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{
		"a.txt":             "hello",
		"node_modules/x.js": "ignored",
	})
	fr := newFakeRemote(rootNode())
	root := rootNode()
	nm := fr.putRemoteFolder(t, root, "node_modules")
	fr.putRemoteFile(t, nm, "x.js", []byte("remote ignored"))

	res, err := newTestEngine(t, fr, local, filepath.Join(t.TempDir(), "index.json"), func(o *Options) {
		o.Mode = ModeTwoWay
		o.Exclude = []string{"node_modules/"}
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Uploaded != 1 || len(res.Conflicts) != 0 {
		t.Fatalf("res = %+v, want only a.txt uploaded", res)
	}
	if got := fr.listCallsFor(nm.LinkID); got != 0 {
		t.Fatalf("excluded remote folder was listed %d time(s)", got)
	}
}
