package backup

import (
	"testing"

	"github.com/Contraculto/hadron/drive"
)

func TestConflictResolvedFlagSeparatesSettledFromReview(t *testing.T) {
	conflicted := func(policy Policy, mode Mode) []Conflict {
		idx := &Index{Entries: map[string]Entry{"a.txt": {Kind: KindFile, LinkID: "l1", Size: 10, ModTime: 100, RemoteSize: 10, RemoteRev: "r1"}}}
		local := []localEntry{{Rel: "a.txt", Size: 20, ModTime: 200}}
		remote := map[string]*drive.Node{"a.txt": remoteFile("l1", "a.txt", 10, "r2")}
		o := planOptions{mode: mode, policy: policy}
		p := buildPlan(local, remote, idx, o)
		return p.Conflicts
	}

	kb := conflicted(KeepBoth, ModeTwoWay)
	if len(kb) != 1 || !kb[0].Resolved || kb[0].Copy == "" {
		t.Fatalf("KeepBoth conflict not marked resolved with copy: %+v", kb)
	}
	lw := conflicted(LocalWins, ModeTwoWay)
	if len(lw) != 1 || !lw[0].Resolved {
		t.Fatalf("LocalWins conflict not marked resolved: %+v", lw)
	}
	pr := conflicted(PreferRemote, ModeTwoWay)
	if len(pr) != 1 || !pr[0].Resolved {
		t.Fatalf("PreferRemote conflict not marked resolved: %+v", pr)
	}
	rw := conflicted(RemoteWins, ModeTwoWay)
	if len(rw) != 1 || rw[0].Resolved {
		t.Fatalf("RemoteWins no-op conflict should stay unresolved: %+v", rw)
	}

	p := buildPlan(
		[]localEntry{{Rel: "clash", Dir: true}},
		map[string]*drive.Node{"clash": remoteFile("f1", "clash", 1, "r")},
		&Index{Entries: map[string]Entry{}},
		planOptions{mode: ModeMirrorUp, policy: LocalWins},
	)
	if len(p.Conflicts) != 1 || p.Conflicts[0].Resolved {
		t.Fatalf("folder/file collision should stay unresolved: %+v", p.Conflicts)
	}

	pm := buildPlan(
		[]localEntry{{Rel: "same.txt", Size: 5, ModTime: 50}},
		map[string]*drive.Node{"same.txt": remoteFile("f2", "same.txt", 5, "r9")},
		&Index{Entries: map[string]Entry{}},
		planOptions{mode: ModeMirrorUp, policy: LocalWins},
	)
	if len(pm.Conflicts) != 1 || !pm.Conflicts[0].Resolved {
		t.Fatalf("mirror LocalWins unindexed collision resolved by revision: %+v", pm.Conflicts)
	}
}
