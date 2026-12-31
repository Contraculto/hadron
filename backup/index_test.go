package backup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIndexRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index.json")
	idx, err := LoadIndex(path)
	if err != nil {
		t.Fatalf("LoadIndex: %v", err)
	}
	if len(idx.Entries) != 0 {
		t.Fatalf("fresh index has %d entries", len(idx.Entries))
	}
	idx.Set("a.txt", Entry{Kind: KindFile, LinkID: "L1", Size: 3, ModTime: 42, RemoteSize: 3})
	idx.Set("dir", Entry{Kind: KindDir, LinkID: "L2"})
	if !idx.Dirty() {
		t.Fatal("index not dirty after Set")
	}
	if err := idx.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if idx.Dirty() {
		t.Fatal("index still dirty after Save")
	}

	loaded, err := LoadIndex(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := loaded.Entries["a.txt"]; got != (Entry{Kind: KindFile, LinkID: "L1", Size: 3, ModTime: 42, RemoteSize: 3}) {
		t.Fatalf("a.txt = %+v", got)
	}
	if got := loaded.Entries["dir"]; got.Kind != KindDir || got.LinkID != "L2" {
		t.Fatalf("dir = %+v", got)
	}

	// A clean index must not rewrite the file (no temp files left behind).
	if err := loaded.Save(); err != nil {
		t.Fatalf("Save clean: %v", err)
	}
	ents, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range ents {
		if e.Name() != "index.json" {
			t.Fatalf("unexpected file left behind: %s", e.Name())
		}
	}
}

func TestIndexLoadMissingIsEmpty(t *testing.T) {
	idx, err := LoadIndex(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatalf("LoadIndex: %v", err)
	}
	if len(idx.Entries) != 0 {
		t.Fatalf("entries = %v", idx.Entries)
	}
}

func TestIndexLoadCorruptReturnsEmptyAndError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	idx, err := LoadIndex(path)
	if err == nil {
		t.Fatal("want error for corrupt index")
	}
	if len(idx.Entries) != 0 {
		t.Fatalf("entries = %v, want empty", idx.Entries)
	}
}

func TestIndexDeleteAndSnapshot(t *testing.T) {
	idx := &Index{Entries: map[string]Entry{}}
	idx.Set("a", Entry{Kind: KindFile})
	idx.Delete("missing") // no-op, must not panic or dirty unexpectedly
	idx.Delete("a")
	if len(idx.Snapshot()) != 0 {
		t.Fatal("entry not deleted")
	}
	snap := idx.Snapshot()
	snap["injected"] = Entry{Kind: KindFile}
	if len(idx.Snapshot()) != 0 {
		t.Fatal("Snapshot aliases internal map")
	}
}

func TestIndexSaveEmptyPathIsInMemory(t *testing.T) {
	idx, err := LoadIndex("")
	if err != nil {
		t.Fatalf("LoadIndex: %v", err)
	}
	idx.Set("a", Entry{Kind: KindFile})
	if err := idx.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if len(idx.Snapshot()) != 1 {
		t.Fatal("in-memory index lost its entry")
	}
}

func TestScanLocalTree(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"a.txt":       "hello",
		"sub/b.txt":   "hi",
		"sub/deep/c":  "x",
		"other/d.txt": "yy",
	})
	entries, err := scanLocal(dir, pathFilter{})
	if err != nil {
		t.Fatalf("scanLocal: %v", err)
	}
	var gotDirs, gotFiles []string
	for _, e := range entries {
		if e.Dir {
			gotDirs = append(gotDirs, e.Rel)
		} else {
			gotFiles = append(gotFiles, e.Rel)
		}
	}
	if joinStrings(gotDirs) != "other,sub,sub/deep" {
		t.Fatalf("dirs = %v", gotDirs)
	}
	if joinStrings(gotFiles) != "a.txt,other/d.txt,sub/b.txt,sub/deep/c" {
		t.Fatalf("files = %v", gotFiles)
	}
	for _, e := range entries {
		if e.Rel == "a.txt" && (e.Size != 5 || e.ModTime == 0) {
			t.Fatalf("a.txt = %+v", e)
		}
	}
}

func TestScanLocalSkipsSymlinks(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.txt": "hello"})
	if err := os.Symlink(filepath.Join(dir, "a.txt"), filepath.Join(dir, "link.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	entries, err := scanLocal(dir, pathFilter{})
	if err != nil {
		t.Fatalf("scanLocal: %v", err)
	}
	for _, e := range entries {
		if e.Rel == "link.txt" {
			t.Fatal("symlink was scanned")
		}
	}
}

func TestScanLocalRejectsNonDirectory(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := scanLocal(file, pathFilter{}); err == nil {
		t.Fatal("want error for a non-directory root")
	}
	if _, err := scanLocal(filepath.Join(dir, "missing"), pathFilter{}); err == nil {
		t.Fatal("want error for a missing root")
	}
}

// TestIndexSetIdenticalDoesNotDirty pins the no-op Set guard: refreshing
// remote metadata over a large index must not mark every unchanged entry dirty
// and force a full rewrite.
func TestIndexSetIdenticalDoesNotDirty(t *testing.T) {
	idx, err := LoadIndex(filepath.Join(t.TempDir(), "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	e := Entry{Kind: KindFile, LinkID: "L1", Size: 3, ModTime: 42}
	idx.Set("a.txt", e)
	if err := idx.Save(); err != nil {
		t.Fatal(err)
	}
	idx.Set("a.txt", e)
	if idx.Dirty() {
		t.Fatal("re-Set with identical entry marked index dirty")
	}
	idx.Set("a.txt", Entry{Kind: KindFile, LinkID: "L1", Size: 4, ModTime: 42})
	if !idx.Dirty() {
		t.Fatal("changed entry did not mark index dirty")
	}
}
