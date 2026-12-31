package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Contraculto/hadron/drive"
)

func localFileContents(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func remoteFileContents(fr *fakeRemote, root *drive.Node) map[string]string {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	out := map[string]string{}
	var walk func(parent *drive.Node, prefix string)
	walk = func(parent *drive.Node, prefix string) {
		for _, k := range fr.children[parent.LinkID] {
			rel := k.Name
			if prefix != "" {
				rel = prefix + "/" + k.Name
			}
			if k.Type == drive.NodeTypeFile {
				out[rel] = string(fr.content[k.LinkID])
			}
			walk(k, rel)
		}
	}
	walk(root, "")
	return out
}

func copyConflictPaths(m map[string]string) []string {
	var out []string
	for rel := range m {
		if strings.Contains(rel, "(conflict ") {
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out
}

func assertSteadyRuns(t *testing.T, fr *fakeRemote, remote Remote, local, statePath string, mut func(*Options), n int, wantLocal, wantRemote map[string]string) {
	t.Helper()
	uploads, revisions, downloads := len(fr.uploads), len(fr.revisions), len(fr.downloads)
	for run := 0; run < 4; run++ {
		e := newTwoWay(t, remote, local, statePath, mut)
		res, err := e.Run(context.Background())
		if err != nil {
			t.Fatalf("steady run %d: %v", run, err)
		}
		if res.Pending() != 0 || len(res.Conflicts) != 0 || len(res.Failed) != 0 {
			t.Fatalf("steady run %d had operations/conflicts: %+v", run, res)
		}
		if res.Unchanged != n {
			t.Fatalf("steady run %d Unchanged = %d, want %d", run, res.Unchanged, n)
		}
	}
	if got := localFileContents(t, local); !reflect.DeepEqual(got, wantLocal) {
		t.Fatalf("local files drifted after steady runs: %v, want %v", got, wantLocal)
	}
	if got := remoteFileContents(fr, rootNode()); !reflect.DeepEqual(got, wantRemote) {
		t.Fatalf("remote tree drifted after steady runs: %v, want %v", got, wantRemote)
	}
	if len(fr.uploads) != uploads || len(fr.revisions) != revisions || len(fr.downloads) != downloads {
		t.Fatalf("repeat transfers after settle: uploads %d->%d, revisions %d->%d, downloads %d->%d",
			uploads, len(fr.uploads), revisions, len(fr.revisions), downloads, len(fr.downloads))
	}
}

func TestKeepBothConvergesAcrossRunsAndRestart(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"docs/a.txt": "base", "keep.txt": "untouched"})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")

	if _, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("run 1: %v", err)
	}
	docsRemote := remoteFileByName(t, fr, rootNode(), "docs")
	fr.putRemoteRevision(t, remoteFileByName(t, fr, docsRemote, "a.txt"), []byte("remote version"))
	aPath := filepath.Join(local, "docs", "a.txt")
	if err := os.WriteFile(aPath, []byte("local version"), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(aPath, future, future); err != nil {
		t.Fatal(err)
	}

	// Run 2 on one Engine instance, Run 3 reusing that instance (in-memory
	// index path), and runs 4-6 on fresh Engines loaded from StatePath.
	e2 := newTwoWay(t, fr, local, statePath, nil)
	res2, err := e2.Run(context.Background())
	if err != nil {
		t.Fatalf("run 2: %v", err)
	}
	if len(res2.Conflicts) != 1 || res2.Conflicts[0].Rel != "docs/a.txt" || res2.Conflicts[0].Copy == "" {
		t.Fatalf("run 2 conflicts = %+v", res2.Conflicts)
	}
	if res2.Downloaded != 1 || res2.Uploaded != 1 || res2.Revised != 1 || len(res2.Failed) != 0 {
		t.Fatalf("run 2 result = %+v", res2)
	}
	copyRel := res2.Conflicts[0].Copy

	wantLocal := map[string]string{
		"docs/a.txt": "local version", copyRel: "remote version", "keep.txt": "untouched",
	}
	wantRemote := map[string]string{
		"docs/a.txt": "local version", copyRel: "remote version", "keep.txt": "untouched",
	}
	if got := localFileContents(t, local); !reflect.DeepEqual(got, wantLocal) {
		t.Fatalf("run 2 local = %v, want %v", got, wantLocal)
	}
	if got := remoteFileContents(fr, rootNode()); !reflect.DeepEqual(got, wantRemote) {
		t.Fatalf("run 2 remote = %v, want %v", got, wantRemote)
	}

	res3, err := e2.Run(context.Background())
	if err != nil || res3.Pending() != 0 || len(res3.Conflicts) != 0 || res3.Unchanged != 3 {
		t.Fatalf("run 3 (same instance) = %+v, err %v", res3, err)
	}
	uploads, revisions, downloads := len(fr.uploads), len(fr.revisions), len(fr.downloads)
	for run := 4; run <= 6; run++ {
		fresh := newTwoWay(t, fr, local, statePath, nil)
		res, err := fresh.Run(context.Background())
		if err != nil || res.Pending() != 0 || len(res.Conflicts) != 0 || res.Unchanged != 3 {
			t.Fatalf("run %d (restarted) = %+v, err %v", run, res, err)
		}
	}
	if len(fr.uploads) != uploads || len(fr.revisions) != revisions || len(fr.downloads) != downloads {
		t.Fatalf("uploads/revisions/downloads changed during steady runs")
	}
	if got := localFileContents(t, local); !reflect.DeepEqual(got, wantLocal) {
		t.Fatalf("local after steady runs = %v, want %v", got, wantLocal)
	}
	if got := remoteFileContents(fr, rootNode()); !reflect.DeepEqual(got, wantRemote) {
		t.Fatalf("remote after steady runs = %v, want %v", got, wantRemote)
	}
}

func TestKeepBothIndependentFilesConverge(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "only local"})
	fr := newFakeRemote(rootNode())
	fr.putRemoteFile(t, rootNode(), "a.txt", []byte("only remote"))
	statePath := filepath.Join(t.TempDir(), "index.json")

	res, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("conflict run: %v", err)
	}
	if len(res.Conflicts) != 1 || res.Conflicts[0].Copy == "" || len(res.Failed) != 0 {
		t.Fatalf("conflict res = %+v", res)
	}
	copyRel := res.Conflicts[0].Copy
	want := map[string]string{"a.txt": "only local", copyRel: "only remote"}
	if got := localFileContents(t, local); !reflect.DeepEqual(got, want) {
		t.Fatalf("local = %v, want %v", got, want)
	}
	if got := remoteFileContents(fr, rootNode()); !reflect.DeepEqual(got, want) {
		t.Fatalf("remote = %v, want %v", got, want)
	}
	assertSteadyRuns(t, fr, fr, local, statePath, nil, 2, want, want)
}

// conflictFaultRemote injects a one-shot failure on conflict-copy downloads or uploads.
type conflictFaultRemote struct {
	Remote
	mu         sync.Mutex
	failCopyDL bool
	failCopyUL bool
}

func (w *conflictFaultRemote) Download(ctx context.Context, f *drive.Node, opts ...drive.TransferOption) (io.ReadCloser, error) {
	w.mu.Lock()
	dl := w.failCopyDL
	w.failCopyDL = false
	w.mu.Unlock()
	if dl {
		return nil, errors.New("injected download failure")
	}
	return w.Remote.Download(ctx, f, opts...)
}

func (w *conflictFaultRemote) Upload(ctx context.Context, parent *drive.Node, name string, r io.Reader, opts ...drive.TransferOption) (*drive.Node, error) {
	if strings.Contains(name, "(conflict ") {
		w.mu.Lock()
		fail := w.failCopyUL
		w.failCopyUL = false
		w.mu.Unlock()
		if fail {
			return nil, errors.New("injected copy upload failure")
		}
	}
	return w.Remote.Upload(ctx, parent, name, r, opts...)
}

func TestKeepBothCopyDownloadFailureDefersBaseRevision(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "base"})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")
	if _, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	fr.putRemoteRevision(t, remoteFileByName(t, fr, rootNode(), "a.txt"), []byte("remote v2"))
	if err := os.WriteFile(filepath.Join(local, "a.txt"), []byte("local v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	cf := &conflictFaultRemote{Remote: fr, failCopyDL: true}
	res, err := newTwoWay(t, cf, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("fault run err = %v", err)
	}
	if len(res.Failed) != 1 || res.Revised != 0 || res.Uploaded != 0 {
		t.Fatalf("fault run = %+v, want 1 failed download, base revision deferred", res)
	}
	if copies := copyConflictPaths(localFileContents(t, local)); len(copies) != 0 {
		t.Fatalf("partial conflict copies left behind: %v", copies)
	}
	if got := remoteFileContents(fr, rootNode())["a.txt"]; got != "remote v2" {
		t.Fatalf("remote base overwritten before copy secured: %q", got)
	}

	res2, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil || len(res2.Conflicts) != 1 || res2.Revised != 1 || res2.Uploaded != 1 || len(res2.Failed) != 0 {
		t.Fatalf("retry run = %+v, err %v", res2, err)
	}
	copyRel := res2.Conflicts[0].Copy
	want := map[string]string{"a.txt": "local v2", copyRel: "remote v2"}
	if got := remoteFileContents(fr, rootNode()); !reflect.DeepEqual(got, want) {
		t.Fatalf("remote after retry = %v, want %v", got, want)
	}
	assertSteadyRuns(t, fr, fr, local, statePath, nil, 2, want, want)
}

func TestKeepBothCopyUploadFailureKeepsLocalCopyAndConverges(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "base"})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")
	if _, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	fr.putRemoteRevision(t, remoteFileByName(t, fr, rootNode(), "a.txt"), []byte("remote v2"))
	if err := os.WriteFile(filepath.Join(local, "a.txt"), []byte("local v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	cf := &conflictFaultRemote{Remote: fr, failCopyUL: true}
	res, err := newTwoWay(t, cf, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("run err = %v", err)
	}
	if len(res.Failed) != 1 || res.Revised != 1 {
		t.Fatalf("copy upload failure run = %+v", res)
	}
	localFiles := localFileContents(t, local)
	copies := copyConflictPaths(localFiles)
	if len(copies) != 1 || localFiles[copies[0]] != "remote v2" {
		t.Fatalf("local conflict copy missing or wrong after failed upload: %v", localFiles)
	}
	copyRel := copies[0]

	res2, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res2.Uploaded != 1 || len(res2.Conflicts) != 0 || len(res2.Failed) != 0 {
		t.Fatalf("recovery run = %+v, want 1 upload, 0 conflicts", res2)
	}
	want := map[string]string{"a.txt": "local v2", copyRel: "remote v2"}
	if got := remoteFileContents(fr, rootNode()); !reflect.DeepEqual(got, want) {
		t.Fatalf("remote after recovery = %v, want %v", got, want)
	}
	assertSteadyRuns(t, fr, fr, local, statePath, nil, 2, want, want)
}

func TestConflictCopyPathAvoidsPlanAndDiskCollisions(t *testing.T) {
	p := Plan{used: map[string]bool{"x.txt": true}}
	first := conflictCopyPath("dir/x.txt", p)
	p.used[first] = true
	second := conflictCopyPath("dir/x.txt", p)
	if first == second || !strings.HasPrefix(second, "dir/x (conflict ") || !strings.HasSuffix(second, ").txt") {
		t.Fatalf("conflict paths not distinct or malformed: %q, %q", first, second)
	}
	// Seeded local scan path also blocks candidate selection.
	full := buildPlan(
		[]localEntry{localFile("a.txt", 4, 10), localFile("a (conflict 2099-01-01 000000).txt", 1, 10)},
		map[string]*drive.Node{"a.txt": remoteFile("f1", "a.txt", 4, "r2")},
		&Index{Entries: map[string]Entry{}},
		planOptions{mode: ModeTwoWay, policy: KeepBoth},
	)
	for _, u := range full.Uploads {
		if u.Copy && u.Rel == "a (conflict 2099-01-01 000000).txt" {
			t.Fatalf("conflict copy collided with scan path")
		}
	}

	// Engine-level: pre-existing symlinks at candidate names (skipped by scanLocal)
	// are never overwritten and their targets stay intact.
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "base", "target.txt": "do not clobber"})
	fr := newFakeRemote(rootNode())
	statePath := filepath.Join(t.TempDir(), "index.json")
	if _, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	fr.putRemoteRevision(t, remoteFileByName(t, fr, rootNode(), "a.txt"), []byte("remote version"))
	if err := os.WriteFile(filepath.Join(local, "a.txt"), []byte("local version!"), 0o644); err != nil {
		t.Fatal(err)
	}

	symlinkNames := map[string]bool{}
	for _, offset := range []int64{0, 1, 2} {
		stamp := time.Now().Add(time.Duration(offset) * time.Second).Format("2006-01-02 150405")
		for _, suffix := range []string{"", "-2", "-3"} {
			name := fmt.Sprintf("a (conflict %s%s).txt", stamp, suffix)
			if err := os.Symlink(filepath.Join(local, "target.txt"), filepath.Join(local, name)); err == nil {
				symlinkNames[name] = true
			}
		}
	}

	res, err := newTwoWay(t, fr, local, statePath, nil).Run(context.Background())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Conflicts) != 1 || res.Conflicts[0].Copy == "" {
		t.Fatalf("conflicts = %+v", res.Conflicts)
	}
	if symlinkNames[res.Conflicts[0].Copy] {
		t.Fatalf("engine chose a pre-existing symlink path %q", res.Conflicts[0].Copy)
	}
	if got := readLocal(t, filepath.Join(local, "target.txt")); got != "do not clobber" {
		t.Fatalf("symlink target was clobbered: %q", got)
	}
	for name := range symlinkNames {
		fi, err := os.Lstat(filepath.Join(local, name))
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("pre-existing symlink %q replaced: fi=%v err=%v", name, fi, err)
		}
	}
	if got := localFileContents(t, local); got[res.Conflicts[0].Copy] != "remote version" {
		t.Fatalf("conflict copy content = %v", got)
	}
}

func TestMassDeletionGuard(t *testing.T) {
	setup := func(t *testing.T) (string, string, *fakeRemote) {
		local := t.TempDir()
		writeTree(t, local, map[string]string{
			"f1.txt": "1", "f2.txt": "2", "f3.txt": "3", "f4.txt": "4", "f5.txt": "5", "f6.txt": "6",
		})
		fr := newFakeRemote(rootNode())
		statePath := filepath.Join(t.TempDir(), "index.json")
		if _, err := newTestEngine(t, fr, local, statePath, nil).Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		return local, statePath, fr
	}

	t.Run("remote deletions above half blocked on Plan and Run", func(t *testing.T) {
		local, statePath, fr := setup(t)
		for _, f := range []string{"f1.txt", "f2.txt", "f3.txt", "f4.txt"} {
			if err := os.Remove(filepath.Join(local, f)); err != nil {
				t.Fatal(err)
			}
		}
		mut := func(o *Options) { o.DeleteRemote = true }
		plan, err := newTestEngine(t, fr, local, statePath, mut).Plan(context.Background())
		if !errors.Is(err, ErrMassDeletion) || plan.Pending() != 0 {
			t.Fatalf("Plan err = %v, want ErrMassDeletion", err)
		}
		var mde *MassDeletionError
		if !errors.As(err, &mde) {
			t.Fatalf("err %T does not expose *MassDeletionError", err)
		}
		if mde.Scope != "remote" || mde.Deletions != 4 || mde.Tracked != 6 || mde.Ratio <= 0.6 || mde.MaxRatio != 0.5 {
			t.Fatalf("MassDeletionError fields = %+v", mde)
		}
		res, err := newTestEngine(t, fr, local, statePath, mut).Run(context.Background())
		if !errors.Is(err, ErrMassDeletion) || res.Deleted != 0 || len(fr.trashed) != 0 {
			t.Fatalf("Run deleted despite guard: res=%+v err=%v trashed=%v", res, err, fr.trashed)
		}
	})

	t.Run("local deletions above half blocked", func(t *testing.T) {
		local, statePath, fr := setup(t)
		for _, name := range []string{"f1.txt", "f2.txt", "f3.txt", "f4.txt"} {
			n := remoteFileByName(t, fr, rootNode(), name)
			fr.remoteTrash(t, n)
		}
		mut := func(o *Options) {
			o.Mode = ModeTwoWay
			o.DeleteLocal = true
		}
		_, err := newTestEngine(t, fr, local, statePath, mut).Run(context.Background())
		if !errors.Is(err, ErrMassDeletion) {
			t.Fatalf("DeleteLocal err = %v, want ErrMassDeletion", err)
		}
		for _, name := range []string{"f1.txt", "f2.txt", "f3.txt", "f4.txt"} {
			if _, err := os.Stat(filepath.Join(local, name)); err != nil {
				t.Fatalf("local %s deleted despite guard", name)
			}
		}
	})

	t.Run("boundary at half passes", func(t *testing.T) {
		local, statePath, fr := setup(t)
		for _, f := range []string{"f1.txt", "f2.txt", "f3.txt"} {
			if err := os.Remove(filepath.Join(local, f)); err != nil {
				t.Fatal(err)
			}
		}
		res, err := newTestEngine(t, fr, local, statePath, func(o *Options) { o.DeleteRemote = true }).Run(context.Background())
		if err != nil || res.Deleted != 3 {
			t.Fatalf("0.50 ratio should pass: res=%+v err=%v", res, err)
		}
	})

	t.Run("AllowMassDeletion and MaxDeleteRatio overrides", func(t *testing.T) {
		local, statePath, fr := setup(t)
		for _, f := range []string{"f1.txt", "f2.txt", "f3.txt", "f4.txt"} {
			_ = os.Remove(filepath.Join(local, f))
		}
		res, err := newTestEngine(t, fr, local, statePath, func(o *Options) {
			o.DeleteRemote = true
			o.AllowMassDeletion = true
		}).Run(context.Background())
		if err != nil || res.Deleted != 4 {
			t.Fatalf("AllowMassDeletion run: res=%+v err=%v", res, err)
		}

		local2, state2, fr2 := setup(t)
		_ = os.Remove(filepath.Join(local2, "f1.txt"))
		_ = os.Remove(filepath.Join(local2, "f2.txt"))
		_, err = newTestEngine(t, fr2, local2, state2, func(o *Options) {
			o.DeleteRemote = true
			o.MaxDeleteRatio = 0.2
		}).Run(context.Background())
		if !errors.Is(err, ErrMassDeletion) {
			t.Fatalf("custom MaxDeleteRatio err = %v, want ErrMassDeletion", err)
		}
		res, err = newTestEngine(t, fr2, local2, state2, func(o *Options) {
			o.DeleteRemote = true
			o.MaxDeleteRatio = 1
		}).Run(context.Background())
		if err != nil || res.Deleted != 2 {
			t.Fatalf("MaxDeleteRatio=1 run: res=%+v err=%v", res, err)
		}
	})

	t.Run("ErrEmptyScan still applies with AllowMassDeletion", func(t *testing.T) {
		local, statePath, fr := setup(t)
		for _, f := range []string{"f1.txt", "f2.txt", "f3.txt", "f4.txt", "f5.txt", "f6.txt"} {
			_ = os.Remove(filepath.Join(local, f))
		}
		_, err := newTestEngine(t, fr, local, statePath, func(o *Options) {
			o.DeleteRemote = true
			o.AllowMassDeletion = true
		}).Run(context.Background())
		if !errors.Is(err, ErrEmptyScan) || errors.Is(err, ErrMassDeletion) {
			t.Fatalf("empty scan err = %v, want ErrEmptyScan only", err)
		}
	})

	t.Run("PlanSummary counts", func(t *testing.T) {
		p := Plan{
			Folders: make([]Item, 1), Uploads: make([]Item, 2), Revisions: make([]Item, 1),
			RemoteMoves: make([]RemoteMove, 1), Conflicts: make([]Conflict, 3), Unchanged: 4,
		}
		s := p.Summary()
		if s.Folders != 1 || s.Uploads != 2 || s.Revisions != 1 || s.RemoteMoves != 1 || s.Conflicts != 3 || s.Unchanged != 4 || p.Pending() != 5 {
			t.Fatalf("summary = %+v, pending = %d", s, p.Pending())
		}
	})
}

// movingFakeRemote adds the optional single-node Move interface on top of fakeRemote.
type movingFakeRemote struct {
	*fakeRemote
	muMove  sync.Mutex
	moves   []string
	moveErr error
}

func (m *movingFakeRemote) Move(_ context.Context, n, newParent *drive.Node) (*drive.Node, error) {
	m.muMove.Lock()
	defer m.muMove.Unlock()
	if m.moveErr != nil {
		return nil, m.moveErr
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for pid, kids := range m.children {
		for i, k := range kids {
			if k.LinkID == n.LinkID {
				m.children[pid] = append(kids[:i:i], kids[i+1:]...)
			}
		}
	}
	stored := m.byID[n.LinkID]
	if stored == nil {
		return nil, errors.New("node not found")
	}
	stored.ParentLinkID = newParent.LinkID
	stored.Name = n.Name
	m.children[newParent.LinkID] = append(m.children[newParent.LinkID], stored)
	m.moves = append(m.moves, n.LinkID+"->"+newParent.LinkID)
	cp := *stored
	return &cp, nil
}

func (m *movingFakeRemote) Rename(_ context.Context, n *drive.Node, newName string) (*drive.Node, error) {
	m.muMove.Lock()
	defer m.muMove.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	stored := m.byID[n.LinkID]
	if stored == nil {
		return nil, errors.New("node not found")
	}
	stored.Name = newName
	m.moves = append(m.moves, "rename:"+n.LinkID+"->"+newName)
	cp := *stored
	return &cp, nil
}

func TestLocalRenamePropagatesRemoteMoveWhenUnambiguous(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"old.txt": "same body", "keep.txt": "other"})
	if err := os.Mkdir(filepath.Join(local, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	fr := &movingFakeRemote{fakeRemote: newFakeRemote(rootNode())}
	statePath := filepath.Join(t.TempDir(), "index.json")
	mut := func(o *Options) {
		o.Mode = ModeTwoWay
		o.DeleteRemote = true
	}
	if _, err := newTwoWay(t, fr, local, statePath, mut).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	oldLinkID := remoteFileByName(t, fr.fakeRemote, rootNode(), "old.txt").LinkID

	// Cross-directory move with unchanged basename uses Move only.
	if err := os.Rename(filepath.Join(local, "old.txt"), filepath.Join(local, "sub", "old.txt")); err != nil {
		t.Fatal(err)
	}
	plan, err := newTwoWay(t, fr, local, statePath, mut).Plan(context.Background())
	if err != nil || len(plan.RemoteMoves) != 1 || plan.RemoteMoves[0].From != "old.txt" || plan.RemoteMoves[0].To != "sub/old.txt" {
		t.Fatalf("plan RemoteMoves = %+v, err %v", plan.RemoteMoves, err)
	}
	if plan.Summary().RemoteMoves != 1 || plan.Summary().Uploads != 0 || plan.Summary().Deletes != 0 {
		t.Fatalf("plan summary = %+v", plan.Summary())
	}

	res, err := newTwoWay(t, fr, local, statePath, mut).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Moved != 1 || res.Uploaded != 0 || res.Deleted != 0 || res.Revised != 0 || len(res.Failed) != 0 {
		t.Fatalf("rename run = %+v, want one remote move only", res)
	}
	if len(fr.moves) != 1 || len(fr.trashed) != 0 || len(fr.uploads) != 2 {
		t.Fatalf("moves=%v trashed=%v uploads=%v, want one Move and no trash/extra upload", fr.moves, fr.trashed, fr.uploads)
	}
	want := map[string]string{"sub/old.txt": "same body", "keep.txt": "other"}
	if got := remoteFileContents(fr.fakeRemote, rootNode()); !reflect.DeepEqual(got, want) {
		t.Fatalf("remote files = %v, want %v", got, want)
	}
	idx := newTwoWay(t, fr, local, statePath, mut).Index()
	if _, ok := idx["old.txt"]; ok || idx["sub/old.txt"].LinkID != oldLinkID {
		t.Fatalf("index after remote move = %+v", idx)
	}
	assertSteadyRuns(t, fr.fakeRemote, fr, local, statePath, mut, 2, want, want)
}

func TestLocalRenamePropagatesSameFolderRename(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"old.txt": "same body", "keep.txt": "other"})
	fr := &movingFakeRemote{fakeRemote: newFakeRemote(rootNode())}
	statePath := filepath.Join(t.TempDir(), "index.json")
	mut := func(o *Options) { o.Mode = ModeTwoWay; o.DeleteRemote = true }
	if _, err := newTwoWay(t, fr, local, statePath, mut).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	oldLinkID := remoteFileByName(t, fr.fakeRemote, rootNode(), "old.txt").LinkID
	if err := os.Rename(filepath.Join(local, "old.txt"), filepath.Join(local, "renamed.txt")); err != nil {
		t.Fatal(err)
	}
	res, err := newTwoWay(t, fr, local, statePath, mut).Run(context.Background())
	if err != nil || res.Moved != 1 || res.Uploaded != 0 || res.Deleted != 0 || len(res.Failed) != 0 {
		t.Fatalf("same-folder rename run = %+v err=%v", res, err)
	}
	idx := newTwoWay(t, fr, local, statePath, mut).Index()
	if idx["renamed.txt"].LinkID != oldLinkID {
		t.Fatalf("index link ID not preserved: %+v", idx)
	}
	want := map[string]string{"renamed.txt": "same body", "keep.txt": "other"}
	assertSteadyRuns(t, fr.fakeRemote, fr, local, statePath, mut, 2, want, want)
}

// batchMovingFakeRemote exercises the optional batch Move signature.
type batchMovingFakeRemote struct {
	*fakeRemote
	batchCalls int
}

func (b *batchMovingFakeRemote) Move(_ context.Context, nodes []*drive.Node, target *drive.Node) error {
	b.batchCalls++
	if len(nodes) != 1 {
		return errors.New("expected one node")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	n := b.byID[nodes[0].LinkID]
	for pid, kids := range b.children {
		for i, k := range kids {
			if k.LinkID == n.LinkID {
				b.children[pid] = append(kids[:i:i], kids[i+1:]...)
			}
		}
	}
	n.ParentLinkID = target.LinkID
	b.children[target.LinkID] = append(b.children[target.LinkID], n)
	return nil
}

func TestLocalRenameRemoteMoveBatchInterfaceAndFailure(t *testing.T) {
	t.Run("batch Move interface supported", func(t *testing.T) {
		local := t.TempDir()
		writeTree(t, local, map[string]string{"old.txt": "content", "sub/.keep": "", "keep.txt": "k"})
		fr := &batchMovingFakeRemote{fakeRemote: newFakeRemote(rootNode())}
		statePath := filepath.Join(t.TempDir(), "index.json")
		mut := func(o *Options) { o.Mode = ModeTwoWay }
		if _, err := newTwoWay(t, fr, local, statePath, mut).Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(local, "old.txt"), filepath.Join(local, "sub", "old.txt")); err != nil {
			t.Fatal(err)
		}
		res, err := newTwoWay(t, fr, local, statePath, mut).Run(context.Background())
		if err != nil || res.Moved != 1 || res.Uploaded != 0 || fr.batchCalls != 1 {
			t.Fatalf("batch move run = %+v, calls=%d err=%v", res, fr.batchCalls, err)
		}
	})

	t.Run("Move failure never trashes old remote node and recovers next run", func(t *testing.T) {
		local := t.TempDir()
		writeTree(t, local, map[string]string{"old.txt": "content", "keep.txt": "k", "sub/.keep": ""})
		fr := &movingFakeRemote{fakeRemote: newFakeRemote(rootNode()), moveErr: errors.New("move failed")}
		statePath := filepath.Join(t.TempDir(), "index.json")
		mut := func(o *Options) { o.Mode = ModeTwoWay; o.DeleteRemote = true }
		if _, err := newTwoWay(t, fr, local, statePath, mut).Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(local, "old.txt"), filepath.Join(local, "sub", "old.txt")); err != nil {
			t.Fatal(err)
		}
		res, err := newTwoWay(t, fr, local, statePath, mut).Run(context.Background())
		if err != nil || len(res.Failed) != 1 || len(fr.trashed) != 0 {
			t.Fatalf("failed move run = %+v err=%v trashed=%v", res, err, fr.trashed)
		}
		if got := remoteFileContents(fr.fakeRemote, rootNode()); got["old.txt"] != "content" {
			t.Fatalf("remote changed despite failed Move: %v", got)
		}

		fr.moveErr = nil
		res2, err := newTwoWay(t, fr, local, statePath, mut).Run(context.Background())
		if err != nil || res2.Moved != 1 || len(res2.Failed) != 0 {
			t.Fatalf("recovered move run = %+v err=%v", res2, err)
		}
	})
}

func TestLocalRenameRemoteMoveAmbiguityAndSafety(t *testing.T) {
	const mt = int64(1700000000000000000)

	t.Run("multiple identical fingerprints are ambiguous", func(t *testing.T) {
		remote := map[string]*drive.Node{
			"old1.txt": remoteFile("f1", "old1.txt", 4, "r1"),
			"old2.txt": remoteFile("f2", "old2.txt", 4, "r1"),
		}
		idx := &Index{Entries: map[string]Entry{
			"old1.txt": {Kind: KindFile, LinkID: "f1", Size: 4, ModTime: mt, RemoteSize: 4, RemoteRev: "r1"},
			"old2.txt": {Kind: KindFile, LinkID: "f2", Size: 4, ModTime: mt, RemoteSize: 4, RemoteRev: "r1"},
		}}
		local := []localEntry{{Rel: "new1.txt", Size: 4, ModTime: mt}, {Rel: "new2.txt", Size: 4, ModTime: mt}}
		p := buildPlan(local, remote, idx, planOptions{mode: ModeTwoWay, moveRemote: true, renameRemote: true})
		if len(p.RemoteMoves) != 0 {
			t.Fatalf("ambiguous pair produced RemoteMoves: %+v", p.RemoteMoves)
		}
	})

	t.Run("local edit with mtime change is not treated as pure rename", func(t *testing.T) {
		remote := map[string]*drive.Node{"old.txt": remoteFile("f1", "old.txt", 4, "r1")}
		idx := &Index{Entries: map[string]Entry{
			"old.txt": {Kind: KindFile, LinkID: "f1", Size: 4, ModTime: mt, RemoteSize: 4, RemoteRev: "r1"},
		}}
		local := []localEntry{{Rel: "new.txt", Size: 4, ModTime: mt + 5}}
		p := buildPlan(local, remote, idx, planOptions{mode: ModeTwoWay, moveRemote: true, renameRemote: true})
		if len(p.RemoteMoves) != 0 {
			t.Fatalf("mtime-changed file produced RemoteMove: %+v", p.RemoteMoves)
		}
	})

	t.Run("remote changed remotely is never moved", func(t *testing.T) {
		local := t.TempDir()
		writeTree(t, local, map[string]string{"old.txt": "body"})
		fr := &movingFakeRemote{fakeRemote: newFakeRemote(rootNode())}
		statePath := filepath.Join(t.TempDir(), "index.json")
		mut := func(o *Options) { o.Mode = ModeTwoWay; o.DeleteRemote = true }
		if _, err := newTwoWay(t, fr, local, statePath, mut).Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(local, "old.txt"), filepath.Join(local, "new.txt")); err != nil {
			t.Fatal(err)
		}
		fr.putRemoteRevision(t, remoteFileByName(t, fr.fakeRemote, rootNode(), "old.txt"), []byte("remote edit"))
		p, err := newTwoWay(t, fr, local, statePath, mut).Plan(context.Background())
		if err != nil || len(p.RemoteMoves) != 0 {
			t.Fatalf("RemoteMoves = %v, err %v, want none when remote changed", p.RemoteMoves, err)
		}
	})

	t.Run("remote renamed too is never moved by local rename", func(t *testing.T) {
		local := t.TempDir()
		writeTree(t, local, map[string]string{"old.txt": "body"})
		fr := &movingFakeRemote{fakeRemote: newFakeRemote(rootNode())}
		statePath := filepath.Join(t.TempDir(), "index.json")
		mut := func(o *Options) { o.Mode = ModeTwoWay }
		if _, err := newTwoWay(t, fr, local, statePath, mut).Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(local, "old.txt"), filepath.Join(local, "local-name.txt")); err != nil {
			t.Fatal(err)
		}
		node := remoteFileByName(t, fr.fakeRemote, rootNode(), "old.txt")
		fr.remoteRename(node, "remote-name.txt")
		p, err := newTwoWay(t, fr, local, statePath, mut).Plan(context.Background())
		if err != nil || len(p.RemoteMoves) != 0 {
			t.Fatalf("RemoteMoves = %v, err %v, want none when remote also renamed", p.RemoteMoves, err)
		}
	})

	t.Run("remote without Move interface keeps legacy behavior", func(t *testing.T) {
		local := t.TempDir()
		writeTree(t, local, map[string]string{"old.txt": "body", "keep.txt": "other"})
		fr := newFakeRemote(rootNode())
		statePath := filepath.Join(t.TempDir(), "index.json")
		mut := func(o *Options) { o.Mode = ModeTwoWay; o.DeleteRemote = true }
		if _, err := newTwoWay(t, fr, local, statePath, mut).Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(local, "old.txt"), filepath.Join(local, "new.txt")); err != nil {
			t.Fatal(err)
		}
		p, err := newTwoWay(t, fr, local, statePath, mut).Plan(context.Background())
		if err != nil || len(p.RemoteMoves) != 0 || len(p.Uploads) != 1 || len(p.Deletes) != 1 {
			t.Fatalf("legacy plan = uploads %v deletes %v moves %v err %v", p.Uploads, p.Deletes, p.RemoteMoves, err)
		}
	})
}
