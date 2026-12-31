package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func stubLookupMount(t *testing.T, fn func(string) (string, string, error)) {
	t.Helper()
	orig := lookupMount
	t.Cleanup(func() { lookupMount = orig })
	lookupMount = fn
}

func TestCheckMountAndHostIdentity(t *testing.T) {
	dir := t.TempDir()
	realID, realFS, err := mountIdentity(dir)
	if err != nil || realID == "" || realFS == "" {
		t.Fatalf("mountIdentity = %q %q err=%v", realID, realFS, err)
	}
	if err := CheckMount(dir, realID, realFS, nil); err != nil {
		t.Fatalf("matching mount: %v", err)
	}
	for _, tc := range []struct {
		id, fs string
	}{
		{"uuid:other", realFS},
		{realID, "not-the-fs"},
	} {
		if err := CheckMount(dir, tc.id, tc.fs, nil); !errors.Is(err, ErrMountMismatch) {
			t.Fatalf("mismatch (%q, %q) error = %v, want ErrMountMismatch", tc.id, tc.fs, err)
		}
	}
	if err := CheckMount(dir, realID, realFS, func(string) (string, string, error) {
		return "", "", errors.New("mount table unreadable")
	}); !errors.Is(err, ErrMountMismatch) {
		t.Fatalf("lookup failure = %v, want ErrMountMismatch", err)
	}
}

func TestMountCoversAndUnescape(t *testing.T) {
	if !mountCovers("/mnt/disk/a", "/mnt/disk") || mountCovers("/mnt/disk2/a", "/mnt/disk") || !mountCovers("/a", "/") {
		t.Fatal("mountCovers boundary wrong")
	}
	if got := unescapeMount(`/mnt/My\040Drive\134sub`); got != "/mnt/My Drive\\sub" {
		t.Fatalf("unescapeMount = %q", got)
	}
	missing := filepath.Join(os.TempDir(), "subatomic-missing-mount-dev-test")
	if _, err := mountDev(missing); err == nil {
		t.Fatal("mountDev on missing path must fail")
	}
}

func TestRunMountMismatchHoldsAndAutoRecovers(t *testing.T) {
	current := "uuid:disk-A"
	stubLookupMount(t, func(string) (string, string, error) { return current, "ntfs3", nil })

	local, statePath, fr := seedSyncedPair(t, map[string]string{"a.txt": "a", "b.txt": "b"})
	idx, err := LoadIndex(statePath)
	if err != nil || idx.MountID != "uuid:disk-A" || idx.MountFS != "ntfs3" {
		t.Fatalf("seeded index mount = %q %q err=%v", idx.MountID, idx.MountFS, err)
	}
	uploadsBefore := len(fr.uploads)

	// Unmounted drive: mountpoint dir still exists on root filesystem.
	current = "uuid:rootfs"
	if err := os.Remove(filepath.Join(local, "b.txt")); err != nil {
		t.Fatal(err)
	}
	e := newTestEngine(t, fr, local, statePath, func(o *Options) { o.DeleteRemote = true })
	if _, err := e.Run(context.Background()); !errors.Is(err, ErrMountMismatch) {
		t.Fatalf("Run err = %v, want ErrMountMismatch", err)
	}
	if _, err := e.Plan(context.Background()); !errors.Is(err, ErrMountMismatch) {
		t.Fatalf("Plan err = %v, want ErrMountMismatch", err)
	}
	if len(fr.trashed) != 0 || len(fr.uploads) != uploadsBefore {
		t.Fatalf("refused run touched remote: trashed=%v uploads=%v", fr.trashed, fr.uploads)
	}
	reloaded, err := LoadIndex(statePath)
	if err != nil || reloaded.MountID != "uuid:disk-A" || len(reloaded.Entries) != 2 {
		t.Fatalf("mismatch overwrote index: %+v err=%v", reloaded, err)
	}

	// Mount back: no user action needed for engine to resume.
	current = "uuid:disk-A"
	e2 := newTestEngine(t, fr, local, statePath, func(o *Options) { o.DeleteRemote = true })
	res, err := e2.Run(context.Background())
	if err != nil || res.Deleted != 1 {
		t.Fatalf("Run after remount res = %+v err=%v, want the 1 real deletion applied", res, err)
	}
}

func TestRunMountLookupFailureIsGuardError(t *testing.T) {
	stubLookupMount(t, func(string) (string, string, error) {
		return "", "", errors.New("no mount table")
	})
	e := newTestEngine(t, newFakeRemote(rootNode()), t.TempDir(), "", nil)
	if _, err := e.Run(context.Background()); !errors.Is(err, ErrMountMismatch) {
		t.Fatalf("Run err = %v, want ErrMountMismatch", err)
	}
}

func TestRunAllowMountChangeRebindsAndPersists(t *testing.T) {
	current := "uuid:old-disk"
	stubLookupMount(t, func(string) (string, string, error) { return current, "ext4", nil })
	local, statePath, fr := seedSyncedPair(t, map[string]string{"a.txt": "a"})

	current = "uuid:new-disk"
	rebinder := newTestEngine(t, fr, local, statePath, func(o *Options) { o.AllowMountChange = true })
	if _, err := rebinder.Run(context.Background()); err != nil {
		t.Fatalf("AllowMountChange Run: %v", err)
	}
	idx, err := LoadIndex(statePath)
	if err != nil || idx.MountID != "uuid:new-disk" {
		t.Fatalf("rebound index MountID = %q err=%v", idx.MountID, err)
	}

	// Strict engine afterwards must reject the old identity and accept new.
	current = "uuid:old-disk"
	strict := newTestEngine(t, fr, local, statePath, nil)
	if _, err := strict.Run(context.Background()); !errors.Is(err, ErrMountMismatch) {
		t.Fatalf("old disk after rebind must fail: %v", err)
	}
	current = "uuid:new-disk"
	strict2 := newTestEngine(t, fr, local, statePath, nil)
	if _, err := strict2.Run(context.Background()); err != nil {
		t.Fatalf("new disk must pass strict run: %v", err)
	}
}

func TestLegacyIndexAdoptsMountOnFirstRun(t *testing.T) {
	stubLookupMount(t, func(string) (string, string, error) { return "uuid:legacy", "ext4", nil })
	root := t.TempDir()
	writeTree(t, root, map[string]string{"a.txt": "a"})
	statePath := filepath.Join(t.TempDir(), "index.json")
	legacy := &Index{path: statePath, dirty: true, Entries: map[string]Entry{
		"a.txt": {Kind: KindFile},
	}}
	if err := legacy.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(statePath)
	if strings.Contains(string(raw), "mount_id") {
		t.Fatal("legacy fixture must not carry mount_id")
	}
	fr := newFakeRemote(rootNode())
	if _, err := newTestEngine(t, fr, root, statePath, nil).Run(context.Background()); err != nil {
		t.Fatalf("legacy first run: %v", err)
	}
	idx, err := LoadIndex(statePath)
	if err != nil || idx.MountID != "uuid:legacy" {
		t.Fatalf("adopted MountID = %q err=%v", idx.MountID, err)
	}
}

func TestInMemoryIndexKeepsMountAcrossRuns(t *testing.T) {
	current := "uuid:m1"
	stubLookupMount(t, func(string) (string, string, error) { return current, "ext4", nil })
	e := newTestEngine(t, newFakeRemote(rootNode()), t.TempDir(), "", nil)
	if _, err := e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	current = "uuid:m2"
	if _, err := e.Run(context.Background()); !errors.Is(err, ErrMountMismatch) {
		t.Fatalf("second in-memory run on new mount err = %v", err)
	}
}

func TestRunRefusesDirectoryOnlyScan(t *testing.T) {
	local, statePath, fr := seedSyncedPair(t, map[string]string{"a.txt": "a", "docs/b.txt": "b"})
	emptyDirKeepDirs := func() {
		for _, f := range []string{"a.txt", filepath.Join("docs", "b.txt")} {
			if err := os.Remove(filepath.Join(local, f)); err != nil {
				t.Fatal(err)
			}
		}
	}
	emptyDirKeepDirs()

	e := newTestEngine(t, fr, local, statePath, func(o *Options) { o.DeleteRemote = true })
	if _, err := e.Run(context.Background()); !errors.Is(err, ErrEmptyScan) {
		t.Fatalf("directory-only Run err = %v, want ErrEmptyScan", err)
	}
	if _, err := e.Plan(context.Background()); !errors.Is(err, ErrEmptyScan) {
		t.Fatalf("directory-only Plan err = %v, want ErrEmptyScan", err)
	}
	if len(fr.trashed) != 0 {
		t.Fatalf("directory-only scan trashed remote nodes: %v", fr.trashed)
	}

	// AllowEmptyScan overrides the file-count check just like the zero-entry one.
	res, err := newTestEngine(t, fr, local, statePath, func(o *Options) {
		o.DeleteRemote = true
		o.AllowEmptyScan = true
		o.AllowMassDeletion = true
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("AllowEmptyScan directory-only Run: %v", err)
	}
	if res.Deleted != 2 {
		t.Fatalf("res = %+v, want the 2 deleted files trashed", res)
	}
}

func TestStableMountIDNonBlockSource(t *testing.T) {
	if id := stableMountID("tmpfs"); id != "" {
		t.Fatalf("stableMountID(tmpfs) = %q, want empty", id)
	}
}
