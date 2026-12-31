package backup

import (
	"sort"
	"strings"
	"testing"

	"github.com/Contraculto/hadron/drive"
)

// remoteFile is a listed remote file with a revision ID.
func remoteFile(linkID, name string, size int64, rev string) *drive.Node {
	return &drive.Node{LinkID: linkID, Name: name, Type: drive.NodeTypeFile, Size: size, RevisionID: rev}
}

func plannerTwoWay(policy Policy, deleteRemote, deleteLocal bool) planOptions {
	return planOptions{mode: ModeTwoWay, policy: policy, deleteRemote: deleteRemote, deleteLocal: deleteLocal}
}

func TestTwoWayPlan(t *testing.T) {
	const mt = int64(1000)

	tests := []struct {
		name string
		// Inputs.
		local        []localEntry
		remote       map[string]*drive.Node
		idx          map[string]Entry
		policy       Policy
		deleteRemote bool
		deleteLocal  bool

		// Expectations.
		wantUploads      []string
		wantRevisions    []string
		wantDownloads    []string
		wantLocalFolders []string
		wantLocalDeletes []string
		wantMoves        map[string]string // from -> to
		wantDeletes      []string
		wantConflicts    []string
		wantUnchanged    int
		wantForget       []string
	}{
		{
			name:          "remote-only file is downloaded",
			local:         []localEntry{},
			remote:        map[string]*drive.Node{"new.txt": remoteFile("f9", "new.txt", 10, "r1")},
			idx:           map[string]Entry{},
			wantDownloads: []string{"new.txt"},
		},
		{
			name:  "remote-only folder is created locally",
			local: []localEntry{},
			remote: map[string]*drive.Node{
				"pics": {LinkID: "d9", Name: "pics", Type: drive.NodeTypeFolder},
			},
			idx:              map[string]Entry{},
			wantLocalFolders: []string{"pics"},
		},
		{
			name:  "remote revision replaces the local copy",
			local: []localEntry{localFile("a.txt", 5, mt)},
			remote: map[string]*drive.Node{
				"a.txt": remoteFile("f1", "a.txt", 5, "r2"),
			},
			idx:           map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"}},
			wantDownloads: []string{"a.txt"},
		},
		{
			name:  "both changed keeps both by default",
			local: []localEntry{localFile("a.txt", 7, mt+1)},
			remote: map[string]*drive.Node{
				"a.txt": remoteFile("f1", "a.txt", 5, "r2"),
			},
			idx:           map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"}},
			policy:        KeepBoth,
			wantConflicts: []string{"a.txt"},
			wantRevisions: []string{"a.txt"},
		},
		{
			name:  "both changed prefers remote when asked",
			local: []localEntry{localFile("a.txt", 7, mt+1)},
			remote: map[string]*drive.Node{
				"a.txt": remoteFile("f1", "a.txt", 5, "r2"),
			},
			idx:           map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"}},
			policy:        PreferRemote,
			wantDownloads: []string{"a.txt"},
			wantConflicts: []string{"a.txt"},
		},
		{
			name:  "both changed prefers local when asked",
			local: []localEntry{localFile("a.txt", 7, mt+1)},
			remote: map[string]*drive.Node{
				"a.txt": remoteFile("f1", "a.txt", 5, "r2"),
			},
			idx:           map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"}},
			policy:        LocalWins,
			wantRevisions: []string{"a.txt"},
			wantConflicts: []string{"a.txt"},
		},
		{
			name:  "remote rename moves the local file",
			local: []localEntry{localFile("old.txt", 5, mt)},
			remote: map[string]*drive.Node{
				"new.txt": remoteFile("f1", "new.txt", 5, "r1"),
			},
			idx:       map[string]Entry{"old.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"}},
			wantMoves: map[string]string{"old.txt": "new.txt"}, // old path retires when the move succeeds
		},
		{
			name:  "remote rename plus local edit keeps both",
			local: []localEntry{localFile("old.txt", 8, mt+1)},
			remote: map[string]*drive.Node{
				"new.txt": remoteFile("f1", "new.txt", 5, "r1"),
			},
			idx:           map[string]Entry{"old.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"}},
			wantUploads:   []string{"old.txt"},
			wantDownloads: []string{"new.txt"},
		},
		{
			name:             "remote deletion removes the local file when enabled",
			local:            []localEntry{localFile("a.txt", 5, mt)},
			remote:           map[string]*drive.Node{},
			idx:              map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"}},
			deleteLocal:      true,
			wantLocalDeletes: []string{"a.txt"},
		},
		{
			name:   "remote deletion is inert when not enabled",
			local:  []localEntry{localFile("a.txt", 5, mt)},
			remote: map[string]*drive.Node{},
			idx:    map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"}},
			// No operation and no forget: the record keeps the file from being
			// resurrected on the next run.
		},
		{
			name:        "remote deletion plus local edit re-uploads",
			local:       []localEntry{localFile("a.txt", 6, mt+1)},
			remote:      map[string]*drive.Node{},
			idx:         map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"}},
			wantUploads: []string{"a.txt"},
		},
		{
			name:         "local deletion trashes the remote copy when enabled",
			local:        []localEntry{},
			remote:       map[string]*drive.Node{"a.txt": remoteFile("f1", "a.txt", 5, "r1")},
			idx:          map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"}},
			deleteRemote: true,
			wantDeletes:  []string{"a.txt"},
		},
		{
			name:   "local deletion is inert when not enabled",
			local:  []localEntry{},
			remote: map[string]*drive.Node{"a.txt": remoteFile("f1", "a.txt", 5, "r1")},
			idx:    map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"}},
		},
		{
			name:  "local deletion never trashes a remote file that changed",
			local: []localEntry{},
			remote: map[string]*drive.Node{
				"a.txt": remoteFile("f1", "a.txt", 9, "r2"),
			},
			idx:           map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"}},
			deleteRemote:  true,
			wantConflicts: []string{"a.txt"},
			wantForget:    []string{"a.txt"},
		},
		{
			name:          "independent files at the same path keep both",
			local:         []localEntry{localFile("a.txt", 7, mt)},
			remote:        map[string]*drive.Node{"a.txt": remoteFile("f1", "a.txt", 5, "r1")},
			idx:           map[string]Entry{},
			policy:        KeepBoth,
			wantConflicts: []string{"a.txt"},
			wantRevisions: []string{"a.txt"},
		},
		{
			name:  "unchanged file on both sides stays put",
			local: []localEntry{localFile("a.txt", 5, mt)},
			remote: map[string]*drive.Node{
				"a.txt": remoteFile("f1", "a.txt", 5, "r1"),
			},
			idx:           map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"}},
			wantUnchanged: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			idx := &Index{Entries: tc.idx}
			plan := buildPlan(tc.local, tc.remote, idx, plannerTwoWay(tc.policy, tc.deleteRemote, tc.deleteLocal))

			wantUploads := tc.wantUploads
			if tc.policy == KeepBoth {
				for _, u := range plan.Uploads {
					if u.Copy && strings.Contains(u.Rel, "(conflict ") {
						wantUploads = append(append([]string(nil), wantUploads...), u.Rel)
					}
				}
				sort.Strings(wantUploads)
			}
			if got := itemRels(plan.Uploads); !equalStrings(got, wantUploads) {
				t.Errorf("uploads = %v, want %v", got, wantUploads)
			}
			if got := itemRels(plan.Revisions); !equalStrings(got, tc.wantRevisions) {
				t.Errorf("revisions = %v, want %v", got, tc.wantRevisions)
			}
			if got := itemRels(plan.LocalFolders); !equalStrings(got, tc.wantLocalFolders) {
				t.Errorf("local folders = %v, want %v", got, tc.wantLocalFolders)
			}
			if got := itemRels(plan.LocalDeletes); !equalStrings(got, tc.wantLocalDeletes) {
				t.Errorf("local deletes = %v, want %v", got, tc.wantLocalDeletes)
			}
			if got := itemRels(plan.Deletes); !equalStrings(got, tc.wantDeletes) {
				t.Errorf("deletes = %v, want %v", got, tc.wantDeletes)
			}
			if got := conflictRels(plan.Conflicts); !equalStrings(got, tc.wantConflicts) {
				t.Errorf("conflicts = %v, want %v", got, tc.wantConflicts)
			}
			if plan.Unchanged != tc.wantUnchanged {
				t.Errorf("unchanged = %d, want %d", plan.Unchanged, tc.wantUnchanged)
			}
			if !equalStrings(plan.forget, tc.wantForget) {
				t.Errorf("forget = %v, want %v", plan.forget, tc.wantForget)
			}

			// Downloads: compare paths, allowing the conflict-copy suffix.
			if tc.policy == KeepBoth && len(tc.wantConflicts) > 0 && len(tc.wantDownloads) == 0 {
				// A conflict copy download must be planned, named after the file.
				if len(plan.Downloads) != 1 || !strings.Contains(plan.Downloads[0].Rel, "(conflict ") {
					t.Errorf("downloads = %v, want one conflict copy", itemRels(plan.Downloads))
				}
			} else if got := itemRels(plan.Downloads); !equalStrings(got, tc.wantDownloads) {
				t.Errorf("downloads = %v, want %v", got, tc.wantDownloads)
			}

			if len(tc.wantMoves) > 0 {
				if len(plan.LocalMoves) != len(tc.wantMoves) {
					t.Fatalf("moves = %+v, want %v", plan.LocalMoves, tc.wantMoves)
				}
				for _, mv := range plan.LocalMoves {
					if tc.wantMoves[mv.From] != mv.To {
						t.Errorf("move %s -> %s, want %s", mv.From, mv.To, tc.wantMoves[mv.From])
					}
				}
			} else if len(plan.LocalMoves) != 0 {
				t.Errorf("moves = %+v, want none", plan.LocalMoves)
			}
		})
	}
}

func TestTwoWayDefaultPolicyIsKeepBoth(t *testing.T) {
	e, err := New(newFakeRemote(rootNode()), Options{
		LocalRoot: t.TempDir(),
		Root:      rootNode(),
		Mode:      ModeTwoWay,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.Options().Policy; got != KeepBoth {
		t.Fatalf("policy = %v, want KeepBoth", got)
	}
	// Mirror mode keeps its local-authoritative default.
	m, err := New(newFakeRemote(rootNode()), Options{LocalRoot: t.TempDir(), Root: rootNode()})
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Options().Policy; got != LocalWins {
		t.Fatalf("mirror policy = %v, want LocalWins", got)
	}
}

func TestModeStrings(t *testing.T) {
	for _, mode := range []Mode{ModeMirrorUp, ModeTwoWay} {
		if got := ModeFromString(mode.String()); got != mode {
			t.Fatalf("%v round-trips to %v", mode, got)
		}
	}
	if ModeFromString("nonsense") != ModeMirrorUp {
		t.Fatal("unknown mode should default to mirror")
	}
}

// TestForcedConflictPolicyPerPath pins the user's answer to one conflict: the
// override applies to that path only, for that run only, and the rest of the
// pair keeps its policy.
func TestForcedConflictPolicyPerPath(t *testing.T) {
	const mt = int64(1000)
	local := []localEntry{
		localFile("a.txt", 7, mt+1),
		localFile("b.txt", 7, mt+1),
	}
	remote := map[string]*drive.Node{
		"a.txt": remoteFile("f1", "a.txt", 5, "r2"),
		"b.txt": remoteFile("f2", "b.txt", 5, "r2"),
	}
	idx := map[string]Entry{
		"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"},
		"b.txt": {Kind: KindFile, LinkID: "f2", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"},
	}

	// "keep local" on a.txt while the pair's policy stays KeepBoth.
	o := plannerTwoWay(KeepBoth, false, false)
	o.force = map[string]Policy{"a.txt": LocalWins}
	plan := buildPlan(local, remote, &Index{Entries: idx}, o)
	if got := itemRels(plan.Revisions); !equalStrings(got, []string{"a.txt", "b.txt"}) {
		t.Fatalf("revisions = %v, want a.txt (forced local) and b.txt (KeepBoth base settles on local)", got)
	}
	var copies []string
	for _, d := range plan.Downloads {
		copies = append(copies, d.Rel)
	}
	if len(copies) != 1 || !strings.Contains(copies[0], "b (conflict ") {
		t.Fatalf("downloads = %v, want only b.txt's conflict copy", copies)
	}

	// "keep remote" on a.txt: it is downloaded over the local file, and the
	// copy the earlier run made is not what gets fetched.
	o = plannerTwoWay(KeepBoth, false, false)
	o.force = map[string]Policy{"a.txt": PreferRemote}
	plan = buildPlan(local, remote, &Index{Entries: idx}, o)
	if len(plan.Downloads) != 2 {
		t.Fatalf("downloads = %v, want a.txt plus b's copy", itemRels(plan.Downloads))
	}
	if plan.Downloads[0].Rel != "a.txt" || plan.Downloads[0].Copy {
		t.Fatalf("first download = %+v, want a.txt itself", plan.Downloads[0])
	}
}

// TestConflictReportsTheCopyPath pins that a KeepBoth conflict names the file
// it actually wrote, which is what the conflict view has to offer a side on.
func TestConflictReportsTheCopyPath(t *testing.T) {
	const mt = int64(1000)
	plan := buildPlan(
		[]localEntry{localFile("a.txt", 7, mt+1)},
		map[string]*drive.Node{"a.txt": remoteFile("f1", "a.txt", 5, "r2")},
		&Index{Entries: map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5, RemoteRev: "r1"}}},
		plannerTwoWay(KeepBoth, false, false),
	)
	if len(plan.Conflicts) != 1 {
		t.Fatalf("conflicts = %+v", plan.Conflicts)
	}
	c := plan.Conflicts[0]
	if c.Copy == "" {
		t.Fatal("conflict does not name its copy")
	}
	if len(plan.Downloads) != 1 || plan.Downloads[0].Rel != c.Copy || !plan.Downloads[0].Copy {
		t.Fatalf("downloads = %+v, copy = %q", plan.Downloads, c.Copy)
	}
	if len(plan.Revisions) != 1 || plan.Revisions[0].Rel != "a.txt" {
		t.Fatalf("revisions = %+v, want base a.txt uploaded as revision", plan.Revisions)
	}
	if len(plan.Uploads) != 1 || plan.Uploads[0].Rel != c.Copy || !plan.Uploads[0].Copy {
		t.Fatalf("uploads = %+v, want conflict copy upload %q", plan.Uploads, c.Copy)
	}
	if !strings.HasPrefix(c.Copy, "a (conflict ") || !strings.HasSuffix(c.Copy, ").txt") {
		t.Fatalf("copy path = %q", c.Copy)
	}
}
