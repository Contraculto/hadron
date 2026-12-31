package backup

import (
	"reflect"
	"testing"

	"github.com/Contraculto/hadron/drive"
)

func mkNode(linkID, name string, typ int, size int64) *drive.Node {
	return &drive.Node{LinkID: linkID, Name: name, Type: typ, Size: size}
}

func localFile(rel string, size, mtime int64) localEntry {
	return localEntry{Rel: rel, Size: size, ModTime: mtime}
}

func localDir(rel string) localEntry { return localEntry{Rel: rel, Dir: true} }

func TestBuildPlan(t *testing.T) {
	const mt = int64(1000)

	tests := []struct {
		name         string
		local        []localEntry
		remote       map[string]*drive.Node
		idx          map[string]Entry
		policy       Policy
		deleteRemote bool

		wantFolders   []string
		wantUploads   []string
		wantRevisions []string
		wantDeletes   []string
		wantConflicts []string
		wantUnchanged int
		wantAdopt     []string
		wantForget    []string
	}{
		{
			name:        "new files and folders are uploaded",
			local:       []localEntry{localDir("docs"), localFile("a.txt", 5, mt), localFile("docs/b.txt", 2, mt)},
			remote:      map[string]*drive.Node{},
			idx:         map[string]Entry{},
			wantFolders: []string{"docs"},
			wantUploads: []string{"a.txt", "docs/b.txt"},
		},
		{
			name:  "unchanged file is left alone",
			local: []localEntry{localFile("a.txt", 5, mt)},
			remote: map[string]*drive.Node{
				"a.txt": mkNode("f1", "a.txt", drive.NodeTypeFile, 5),
			},
			idx:           map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5}},
			wantUnchanged: 1,
		},
		{
			name:  "locally changed file becomes a revision",
			local: []localEntry{localFile("a.txt", 7, mt+1)},
			remote: map[string]*drive.Node{
				"a.txt": mkNode("f1", "a.txt", drive.NodeTypeFile, 5),
			},
			idx:           map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5}},
			wantRevisions: []string{"a.txt"},
		},
		{
			name:  "same size but newer mtime is still a change",
			local: []localEntry{localFile("a.txt", 5, mt+9)},
			remote: map[string]*drive.Node{
				"a.txt": mkNode("f1", "a.txt", drive.NodeTypeFile, 5),
			},
			idx:           map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5}},
			wantRevisions: []string{"a.txt"},
		},
		{
			name:  "remote drift with LocalWins is a reported revision",
			local: []localEntry{localFile("a.txt", 5, mt)},
			remote: map[string]*drive.Node{
				"a.txt": mkNode("f1", "a.txt", drive.NodeTypeFile, 9),
			},
			idx:           map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5}},
			wantRevisions: []string{"a.txt"},
			wantConflicts: []string{"a.txt"},
		},
		{
			name:  "remote drift with RemoteWins is only reported",
			local: []localEntry{localFile("a.txt", 5, mt)},
			remote: map[string]*drive.Node{
				"a.txt": mkNode("f1", "a.txt", drive.NodeTypeFile, 9),
			},
			idx:           map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5}},
			policy:        RemoteWins,
			wantConflicts: []string{"a.txt"},
		},
		{
			name:  "changed on both sides with LocalWins uploads a revision",
			local: []localEntry{localFile("a.txt", 6, mt+1)},
			remote: map[string]*drive.Node{
				"a.txt": mkNode("f1", "a.txt", drive.NodeTypeFile, 9),
			},
			idx:           map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5}},
			wantRevisions: []string{"a.txt"},
			wantConflicts: []string{"a.txt"},
		},
		{
			// The server reports stored (encrypted) sizes, so an unrecorded
			// remote file cannot be proven identical to the local one.
			name:  "unrecorded remote file is a conflict",
			local: []localEntry{localFile("a.txt", 5, mt)},
			remote: map[string]*drive.Node{
				"a.txt": mkNode("f1", "a.txt", drive.NodeTypeFile, 11),
			},
			idx:           map[string]Entry{},
			wantRevisions: []string{"a.txt"},
			wantConflicts: []string{"a.txt"},
		},
		{
			name:  "existing remote folder is adopted, not recreated",
			local: []localEntry{localDir("docs")},
			remote: map[string]*drive.Node{
				"docs": mkNode("d1", "docs", drive.NodeTypeFolder, 0),
			},
			idx:       map[string]Entry{},
			wantAdopt: []string{"docs"},
		},
		{
			name:  "remote file where a local folder sits is a conflict",
			local: []localEntry{localDir("docs"), localFile("docs/a.txt", 1, mt)},
			remote: map[string]*drive.Node{
				"docs": mkNode("f1", "docs", drive.NodeTypeFile, 3),
			},
			idx:           map[string]Entry{},
			wantConflicts: []string{"docs"},
			wantUploads:   []string{"docs/a.txt"},
		},
		{
			name:  "remote folder where a local file sits is a conflict",
			local: []localEntry{localFile("docs", 1, mt)},
			remote: map[string]*drive.Node{
				"docs": mkNode("d1", "docs", drive.NodeTypeFolder, 0),
			},
			idx:           map[string]Entry{},
			wantConflicts: []string{"docs"},
		},
		{
			name:         "locally deleted file is trashed when enabled",
			local:        []localEntry{},
			remote:       map[string]*drive.Node{"a.txt": mkNode("f1", "a.txt", drive.NodeTypeFile, 5)},
			idx:          map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5}},
			deleteRemote: true,
			wantDeletes:  []string{"a.txt"},
		},
		{
			name:       "locally deleted file is only forgotten by default",
			local:      []localEntry{},
			remote:     map[string]*drive.Node{"a.txt": mkNode("f1", "a.txt", drive.NodeTypeFile, 5)},
			idx:        map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "f1", Size: 5, ModTime: mt, RemoteSize: 5}},
			wantForget: []string{"a.txt"},
		},
		{
			name:   "unknown remote files are never deleted",
			local:  []localEntry{},
			remote: map[string]*drive.Node{"stranger.txt": mkNode("f9", "stranger.txt", drive.NodeTypeFile, 5)},
			idx:    map[string]Entry{},
		},
		{
			name:        "vanished remote file is uploaded again",
			local:       []localEntry{localFile("a.txt", 5, mt)},
			remote:      map[string]*drive.Node{},
			idx:         map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "gone", Size: 5, ModTime: mt, RemoteSize: 5}},
			wantUploads: []string{"a.txt"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			idx := &Index{Entries: tc.idx}
			if idx.Entries == nil {
				idx.Entries = map[string]Entry{}
			}
			plan := buildPlan(tc.local, tc.remote, idx, planOptions{
				policy:       tc.policy,
				deleteRemote: tc.deleteRemote,
			})

			if got := itemRels(plan.Folders); !equalStrings(got, tc.wantFolders) {
				t.Errorf("folders = %v, want %v", got, tc.wantFolders)
			}
			if got := itemRels(plan.Uploads); !equalStrings(got, tc.wantUploads) {
				t.Errorf("uploads = %v, want %v", got, tc.wantUploads)
			}
			if got := itemRels(plan.Revisions); !equalStrings(got, tc.wantRevisions) {
				t.Errorf("revisions = %v, want %v", got, tc.wantRevisions)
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
			var adopt []string
			for rel := range plan.adopt {
				adopt = append(adopt, rel)
			}
			if !equalStrings(adopt, tc.wantAdopt) {
				t.Errorf("adopt = %v, want %v", adopt, tc.wantAdopt)
			}
			if !equalStrings(plan.forget, tc.wantForget) {
				t.Errorf("forget = %v, want %v", plan.forget, tc.wantForget)
			}
		})
	}
}

func TestBuildPlanCreatesParentsBeforeChildren(t *testing.T) {
	local := []localEntry{localDir("z"), localDir("z/deep"), localDir("z/deep/deeper"), localDir("a")}
	plan := buildPlan(local, map[string]*drive.Node{}, &Index{Entries: map[string]Entry{}}, planOptions{})
	want := []string{"a", "z", "z/deep", "z/deep/deeper"}
	if !reflect.DeepEqual(itemRels(plan.Folders), want) {
		t.Fatalf("folder order = %v, want %v", itemRels(plan.Folders), want)
	}
}

func TestPlanPending(t *testing.T) {
	p := Plan{
		Folders:   []Item{{Rel: "a"}},
		Uploads:   []Item{{Rel: "b"}, {Rel: "c"}},
		Revisions: []Item{{Rel: "d"}},
		Deletes:   []Item{{Rel: "e"}},
	}
	if p.Pending() != 5 {
		t.Fatalf("Pending = %d, want 5", p.Pending())
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
