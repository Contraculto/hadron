//go:build integration

// Package integration runs the M0 vertical slice against a real Proton
// account. Run with:
//
//	PROTON_TEST_USER=you@proton.me \
//	PROTON_TEST_PASSWORD=... \
//	PROTON_TEST_MAILBOX_PASSWORD=... \  # optional; defaults to login password
//	PROTON_TEST_TOTP=123456 \           # optional; current 2FA code if enabled
//	go test -tags=integration ./integration/ -v -timeout 5m
//
// The test uploads one small file to the root folder and then makes a
// best-effort attempt to delete it. Any leftover file is named so it can be
// found and removed by hand.
package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/auth"
	"github.com/Contraculto/hadron/backup"
	"github.com/Contraculto/hadron/drive"
)

const appVersion = "external-drive-hadron@0.10.0-alpha"

func TestM0Slice(t *testing.T) {
	user := os.Getenv("PROTON_TEST_USER")
	pass := os.Getenv("PROTON_TEST_PASSWORD")
	if user == "" || pass == "" {
		t.Skip("PROTON_TEST_USER/PROTON_TEST_PASSWORD not set")
	}
	mailboxPass := os.Getenv("PROTON_TEST_MAILBOX_PASSWORD")
	if mailboxPass == "" {
		mailboxPass = pass
	}
	totp := os.Getenv("PROTON_TEST_TOTP")

	t.Log(auth.Disclosure) // third-party disclosure, per Proton's requirements

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	// 1. Login (SRP).
	apiClient := api.New(api.Config{AppVersion: appVersion})
	sess, err := auth.Login(ctx, apiClient, auth.Credentials{
		Username: user,
		Password: pass,
		TOTP: func() (string, error) {
			if totp == "" {
				return "", fmt.Errorf("account requires 2FA; set PROTON_TEST_TOTP")
			}
			return totp, nil
		},
	})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	t.Logf("logged in, scope=%s passwordMode=%d", sess.Scope, sess.PasswordMode)

	// 2. Unlock keyring + resolve root.
	dc, err := drive.New(ctx, apiClient, mailboxPass)
	if err != nil {
		t.Fatalf("drive.New: %v", err)
	}
	root, err := dc.Root(ctx)
	if err != nil {
		t.Fatalf("root: %v", err)
	}
	t.Logf("main share root: %s", root.LinkID)

	// 3. List root.
	nodes, err := dc.List(ctx, root)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	t.Logf("root has %d children", len(nodes))

	// 4. Upload a small file.
	content := make([]byte, 100*1024)
	if _, err := rand.Read(content); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("subatomic-m0-test-%d.bin", time.Now().Unix())
	up, err := dc.Upload(ctx, root, name, bytes.NewReader(content))
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	t.Logf("uploaded %s as %s", name, up.LinkID)

	// 5. Re-list and find it (proves server-side state).
	nodes, err = dc.List(ctx, root)
	if err != nil {
		t.Fatalf("re-list: %v", err)
	}
	var found *drive.Node
	for _, n := range nodes {
		if n.LinkID == up.LinkID {
			found = n
			break
		}
	}
	if found == nil {
		t.Fatalf("uploaded file %s not found in listing", up.LinkID)
	}

	// 6. Download and byte-compare.
	rc, err := dc.Download(ctx, found)
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	got, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatalf("download read: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatal("downloaded content does not match uploaded content")
	}
	t.Logf("M0 slice complete: %d bytes round-tripped", len(got))

	// 7. Best-effort cleanup: move the test file to trash so the account stays tidy.
	if err := dc.Trash(ctx, up); err != nil {
		t.Logf("cleanup: could not trash test file: %v", err)
	}
}

// TestFolderSlice exercises the folder milestone against the real server:
// create-folder, recursive upload, conflict skip + overwrite. Requires
// PROTON_TEST_USER / PROTON_TEST_PASSWORD (and optionally
// PROTON_TEST_MAILBOX_PASSWORD / PROTON_TEST_TOTP, as in TestM0Slice).
func TestFolderSlice(t *testing.T) {
	user := os.Getenv("PROTON_TEST_USER")
	pass := os.Getenv("PROTON_TEST_PASSWORD")
	if user == "" || pass == "" {
		t.Skip("PROTON_TEST_USER/PASSWORD not set")
	}
	mailboxPass := os.Getenv("PROTON_TEST_MAILBOX_PASSWORD")
	if mailboxPass == "" {
		mailboxPass = pass
	}
	totp := os.Getenv("PROTON_TEST_TOTP")

	t.Log(auth.Disclosure) // third-party disclosure, per Proton's requirements

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	apiClient := api.New(api.Config{AppVersion: appVersion})
	sess, err := auth.Login(ctx, apiClient, auth.Credentials{
		Username: user,
		Password: pass,
		TOTP: func() (string, error) {
			if totp == "" {
				return "", fmt.Errorf("account requires 2FA; set PROTON_TEST_TOTP")
			}
			return totp, nil
		},
	})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	_ = sess
	cli, err := drive.New(ctx, apiClient, mailboxPass)
	if err != nil {
		t.Fatalf("drive client: %v", err)
	}
	root, err := cli.Root(ctx)
	if err != nil {
		t.Fatalf("root: %v", err)
	}

	// Local tree: top.txt, sub/inner.txt.
	local := t.TempDir()
	if err := os.MkdirAll(filepath.Join(local, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "top.txt"), []byte("top"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "sub", "inner.txt"), []byte("inner"), 0o644); err != nil {
		t.Fatal(err)
	}

	folderName := fmt.Sprintf("subatomic-it-folder-%d", time.Now().Unix())
	folder, err := cli.CreateFolder(ctx, root, folderName)
	if err != nil {
		t.Fatalf("create folder: %v", err)
	}
	t.Cleanup(func() { _ = cli.Trash(ctx, folder) })

	res, err := cli.UploadTree(ctx, folder, local, drive.TreeOptions{})
	if err != nil {
		t.Fatalf("upload tree: %v", err)
	}
	if len(res.Uploaded) != 2 || len(res.Failed) != 0 {
		t.Fatalf("result = %+v, errs = %v", res, res.Err)
	}

	// Second run: both files conflict; default is skip.
	res2, err := cli.UploadTree(ctx, folder, local, drive.TreeOptions{})
	if err != nil {
		t.Fatalf("re-upload tree: %v", err)
	}
	if len(res2.Skipped) != 2 {
		t.Fatalf("second run skipped = %v", res2.Skipped)
	}

	// Third run: overwrite as new revisions.
	res3, err := cli.UploadTree(ctx, folder, local, drive.TreeOptions{
		OnConflictPrompt: func(paths []string) (drive.ConflictAction, error) {
			return drive.OverwriteRevision, nil
		},
	})
	if err != nil {
		t.Fatalf("overwrite run: %v", err)
	}
	if len(res3.Uploaded) != 2 {
		t.Fatalf("overwrite run uploaded = %v, errs = %v", res3.Uploaded, res3.Err)
	}

	// The folder contains exactly the expected structure: no duplicates.
	kids, err := cli.List(ctx, folder)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	names := map[string]int{}
	var sub *drive.Node
	for _, k := range kids {
		names[k.Name]++
		if k.Name == "sub" {
			sub = k
		}
	}
	if names["top.txt"] != 1 || names["sub"] != 1 {
		t.Fatalf("children = %v", names)
	}
	if sub == nil {
		t.Fatal("sub folder missing")
	}
	subKids, err := cli.List(ctx, sub)
	if err != nil {
		t.Fatalf("list sub: %v", err)
	}
	if len(subKids) != 1 || subKids[0].Name != "inner.txt" {
		t.Fatalf("sub children = %+v", subKids)
	}
}

// TestBackupSlice exercises the mirror engine against the real server: a first
// run uploads, a second run of the same tree is a no-op, and a changed file is
// uploaded as a new revision. Requires the same env vars as TestM0Slice.
func TestBackupSlice(t *testing.T) {
	user := os.Getenv("PROTON_TEST_USER")
	pass := os.Getenv("PROTON_TEST_PASSWORD")
	if user == "" || pass == "" {
		t.Skip("PROTON_TEST_USER/PASSWORD not set")
	}
	mailboxPass := os.Getenv("PROTON_TEST_MAILBOX_PASSWORD")
	if mailboxPass == "" {
		mailboxPass = pass
	}
	totp := os.Getenv("PROTON_TEST_TOTP")

	t.Log(auth.Disclosure) // third-party disclosure, per Proton's requirements

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	apiClient := api.New(api.Config{AppVersion: appVersion})
	if _, err := auth.Login(ctx, apiClient, auth.Credentials{
		Username: user,
		Password: pass,
		TOTP: func() (string, error) {
			if totp == "" {
				return "", fmt.Errorf("account requires 2FA; set PROTON_TEST_TOTP")
			}
			return totp, nil
		},
	}); err != nil {
		t.Fatalf("login: %v", err)
	}
	cli, err := drive.New(ctx, apiClient, mailboxPass)
	if err != nil {
		t.Fatalf("drive client: %v", err)
	}
	root, err := cli.Root(ctx)
	if err != nil {
		t.Fatalf("root: %v", err)
	}

	local := t.TempDir()
	if err := os.MkdirAll(filepath.Join(local, "notes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "notes", "a.txt"), []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "top.txt"), []byte("top"), 0o644); err != nil {
		t.Fatal(err)
	}

	folderName := fmt.Sprintf("subatomic-backup-%d", time.Now().Unix())
	folder, err := cli.CreateFolder(ctx, root, folderName)
	if err != nil {
		t.Fatalf("create folder: %v", err)
	}
	t.Cleanup(func() { _ = cli.Trash(ctx, folder) })

	statePath := filepath.Join(t.TempDir(), "index.json")
	engine, err := backup.New(cli, backup.Options{
		LocalRoot: local,
		Root:      folder,
		StatePath: statePath,
	})
	if err != nil {
		t.Fatalf("backup.New: %v", err)
	}

	// First run: one folder, two files.
	res, err := engine.Run(ctx)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if res.Folders != 1 || res.Uploaded != 2 || len(res.Failed) != 0 {
		t.Fatalf("first run = %+v (failures %v)", res, res.Failed)
	}

	// Second run with the same tree: nothing to do.
	res2, err := engine.Run(ctx)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if res2.Pending() != 0 || res2.Unchanged != 2 {
		t.Fatalf("second run = %+v, want a no-op", res2)
	}

	// Change a file: it is uploaded as a new revision.
	if err := os.WriteFile(filepath.Join(local, "notes", "a.txt"), []byte("alpha and more"), 0o644); err != nil {
		t.Fatal(err)
	}
	res3, err := engine.Run(ctx)
	if err != nil {
		t.Fatalf("third run: %v", err)
	}
	if res3.Revised != 1 || len(res3.Failed) != 0 {
		t.Fatalf("third run = %+v (failures %v)", res3, res3.Failed)
	}

	// The remote tree mirrors the local one.
	kids, err := cli.List(ctx, folder)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(kids) != 2 {
		t.Fatalf("remote root children = %d, want 2", len(kids))
	}
	var notes, top *drive.Node
	for _, k := range kids {
		switch k.Name {
		case "notes":
			notes = k
		case "top.txt":
			top = k
		}
	}
	if notes == nil || top == nil {
		t.Fatalf("remote children = %+v", kids)
	}
	subKids, err := cli.List(ctx, notes)
	if err != nil {
		t.Fatalf("list notes: %v", err)
	}
	if len(subKids) != 1 || subKids[0].Name != "a.txt" {
		t.Fatalf("notes children = %+v", subKids)
	}
	// The listing reports stored (encrypted) block bytes, so prove the
	// revision landed by downloading it.
	rc, err := cli.Download(ctx, subKids[0])
	if err != nil {
		t.Fatalf("download a.txt: %v", err)
	}
	body, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatalf("read a.txt: %v", err)
	}
	if string(body) != "alpha and more" {
		t.Fatalf("a.txt content = %q, want the revised local content", body)
	}

	// Delete a local file with DeleteRemote off: the remote copy stays.
	if err := os.Remove(filepath.Join(local, "top.txt")); err != nil {
		t.Fatal(err)
	}
	res4, err := engine.Run(ctx)
	if err != nil {
		t.Fatalf("fourth run: %v", err)
	}
	if res4.Deleted != 0 {
		t.Fatalf("fourth run deleted %d files", res4.Deleted)
	}
	kids, err = cli.List(ctx, folder)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(kids) != 2 {
		t.Fatalf("remote children after local delete = %d, want 2", len(kids))
	}
}

// TestMutationSlice exercises rename, move, version history, and the trash
// lifecycle (list, restore, delete permanently) against the real server.
// Requires the same env vars as TestM0Slice.
func TestMutationSlice(t *testing.T) {
	user := os.Getenv("PROTON_TEST_USER")
	pass := os.Getenv("PROTON_TEST_PASSWORD")
	if user == "" || pass == "" {
		t.Skip("PROTON_TEST_USER/PASSWORD not set")
	}
	mailboxPass := os.Getenv("PROTON_TEST_MAILBOX_PASSWORD")
	if mailboxPass == "" {
		mailboxPass = pass
	}
	totp := os.Getenv("PROTON_TEST_TOTP")

	t.Log(auth.Disclosure)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	apiClient := api.New(api.Config{AppVersion: appVersion})
	if _, err := auth.Login(ctx, apiClient, auth.Credentials{
		Username: user,
		Password: pass,
		TOTP: func() (string, error) {
			if totp == "" {
				return "", fmt.Errorf("account requires 2FA; set PROTON_TEST_TOTP")
			}
			return totp, nil
		},
	}); err != nil {
		t.Fatalf("login: %v", err)
	}
	cli, err := drive.New(ctx, apiClient, mailboxPass)
	if err != nil {
		t.Fatalf("drive client: %v", err)
	}
	root, err := cli.Root(ctx)
	if err != nil {
		t.Fatalf("root: %v", err)
	}

	stamp := time.Now().Unix()
	nameA := fmt.Sprintf("subatomic-it-a-%d", stamp)
	nameB := fmt.Sprintf("subatomic-it-b-%d", stamp)
	a, err := cli.CreateFolder(ctx, root, nameA)
	if err != nil {
		t.Fatalf("create folder a: %v", err)
	}
	b, err := cli.CreateFolder(ctx, root, nameB)
	if err != nil {
		t.Fatalf("create folder b: %v", err)
	}
	t.Cleanup(func() {
		for _, n := range []*drive.Node{a, b} {
			_ = cli.Trash(ctx, n)
		}
		if res, err := cli.DeletePermanently(ctx, root.VolumeID, a.LinkID, b.LinkID); err == nil {
			for _, r := range res {
				t.Logf("cleanup %s: %v", r.LinkID[:8], r.Err)
			}
		}
	})

	// 1. Upload, then rename.
	f, err := cli.Upload(ctx, a, "f.txt", strings.NewReader("v1"))
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	f, err = cli.Rename(ctx, f, "g.txt")
	if err != nil {
		t.Fatalf("rename: %v", err)
	}
	if f.Name != "g.txt" {
		t.Fatalf("renamed node = %q", f.Name)
	}
	kids, err := cli.List(ctx, a)
	if err != nil {
		t.Fatalf("list a: %v", err)
	}
	if len(kids) != 1 || kids[0].Name != "g.txt" {
		t.Fatalf("folder a after rename = %+v", kids)
	}

	// 2. Move to folder b via the verified share-scoped move route.
	kids, _ = cli.List(ctx, a)
	if _, err := cli.Move(ctx, kids[0], b); err != nil {
		t.Fatalf("move: %v", err)
	}
	kidsA, err := cli.List(ctx, a)
	if err != nil {
		t.Fatalf("list a: %v", err)
	}
	kidsB, err := cli.List(ctx, b)
	if err != nil {
		t.Fatalf("list b: %v", err)
	}
	if len(kidsA) != 0 {
		t.Fatalf("folder a still holds %+v", kidsA)
	}
	if len(kidsB) != 1 || kidsB[0].Name != "g.txt" {
		t.Fatalf("folder b = %+v", kidsB)
	}
	file := kidsB[0]

	// 3. Version history: upload a revision, then restore the old one.
	if _, err := cli.UploadRevision(ctx, file, strings.NewReader("v2-longer")); err != nil {
		t.Fatalf("upload revision: %v", err)
	}
	kidsB, _ = cli.List(ctx, b)
	file = kidsB[0]
	revs, err := cli.Revisions(ctx, file)
	if err != nil {
		t.Fatalf("revisions: %v", err)
	}
	if len(revs) < 2 {
		t.Fatalf("revisions = %+v, want at least 2", revs)
	}
	var oldRev, currentRev *drive.RevisionInfo
	for i := range revs {
		if revs[i].Current {
			currentRev = &revs[i]
		} else if revs[i].State == drive.RevisionObsolete && oldRev == nil {
			oldRev = &revs[i]
		}
	}
	if currentRev == nil || oldRev == nil {
		t.Fatalf("revisions = %+v", revs)
	}
	if err := cli.RestoreRevision(ctx, file, oldRev.ID); err != nil {
		t.Fatalf("restore revision: %v", err)
	}
	// Restoring is server-side and asynchronous: poll for the old content.
	var body []byte
	deadline := time.Now().Add(30 * time.Second)
	for {
		kidsB, err = cli.List(ctx, b)
		if err != nil {
			t.Fatalf("list b after restore: %v", err)
		}
		if len(kidsB) != 1 {
			t.Fatalf("folder b after restore = %+v", kidsB)
		}
		rc, err := cli.Download(ctx, kidsB[0])
		if err != nil {
			t.Fatalf("download after restore: %v", err)
		}
		body, err = io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read after restore: %v", err)
		}
		if string(body) == "v1" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("content after restore = %q, want the old revision", body)
		}
		time.Sleep(2 * time.Second)
	}

	// 4. Trash lifecycle: list, restore, then delete permanently.
	if err := cli.Trash(ctx, kidsB[0]); err != nil {
		t.Fatalf("trash: %v", err)
	}
	entries, err := cli.TrashList(ctx, root)
	if err != nil {
		t.Fatalf("trash list: %v", err)
	}
	var trashed *drive.TrashEntry
	for i := range entries {
		if entries[i].LinkID == file.LinkID {
			trashed = &entries[i]
		}
	}
	if trashed == nil {
		t.Fatalf("trashed file %s not listed (%d entries)", file.LinkID, len(entries))
	}
	if !trashed.NameKnown || trashed.Name != "g.txt" {
		t.Fatalf("trashed entry = %+v, want name g.txt", trashed)
	}

	results, err := cli.Restore(ctx, root.VolumeID, file.LinkID)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	for _, r := range results {
		if r.Err != nil {
			t.Fatalf("restore %s: %v", r.LinkID, r.Err)
		}
	}
	kidsB, err = cli.List(ctx, b)
	if err != nil {
		t.Fatalf("list b after restore: %v", err)
	}
	if len(kidsB) != 1 || kidsB[0].LinkID != file.LinkID {
		t.Fatalf("folder b after restore = %+v", kidsB)
	}

	if err := cli.Trash(ctx, kidsB[0]); err != nil {
		t.Fatalf("second trash: %v", err)
	}
	results, err = cli.DeletePermanently(ctx, root.VolumeID, file.LinkID)
	if err != nil {
		t.Fatalf("delete permanently: %v", err)
	}
	for _, r := range results {
		if r.Err != nil {
			t.Fatalf("delete permanently %s: %v", r.LinkID, r.Err)
		}
	}
	entries, err = cli.TrashList(ctx, root)
	if err != nil {
		t.Fatalf("trash list after purge: %v", err)
	}
	for _, e := range entries {
		if e.LinkID == file.LinkID {
			t.Fatalf("purged file still listed in trash: %+v", e)
		}
	}
}

// TestTwoWaySlice exercises two-way sync against the real server. Remote
// changes are produced through the library itself (a second client upload,
// an upload revision, a trash), which is exactly what another device would do.
func TestTwoWaySlice(t *testing.T) {
	user := os.Getenv("PROTON_TEST_USER")
	pass := os.Getenv("PROTON_TEST_PASSWORD")
	if user == "" || pass == "" {
		t.Skip("PROTON_TEST_USER/PASSWORD not set")
	}
	mailboxPass := os.Getenv("PROTON_TEST_MAILBOX_PASSWORD")
	if mailboxPass == "" {
		mailboxPass = pass
	}
	totp := os.Getenv("PROTON_TEST_TOTP")

	t.Log(auth.Disclosure)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()

	apiClient := api.New(api.Config{AppVersion: appVersion})
	if _, err := auth.Login(ctx, apiClient, auth.Credentials{
		Username: user,
		Password: pass,
		TOTP: func() (string, error) {
			if totp == "" {
				return "", fmt.Errorf("account requires 2FA; set PROTON_TEST_TOTP")
			}
			return totp, nil
		},
	}); err != nil {
		t.Fatalf("login: %v", err)
	}
	cli, err := drive.New(ctx, apiClient, mailboxPass)
	if err != nil {
		t.Fatalf("drive client: %v", err)
	}
	root, err := cli.Root(ctx)
	if err != nil {
		t.Fatalf("root: %v", err)
	}

	local := t.TempDir()
	if err := os.MkdirAll(filepath.Join(local, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "docs", "local.txt"), []byte("local content"), 0o644); err != nil {
		t.Fatal(err)
	}

	folderName := fmt.Sprintf("subatomic-twoway-%d", time.Now().Unix())
	folder, err := cli.CreateFolder(ctx, root, folderName)
	if err != nil {
		t.Fatalf("create folder: %v", err)
	}
	t.Cleanup(func() { _ = cli.Trash(ctx, folder) })

	statePath := filepath.Join(t.TempDir(), "index.json")
	newEngine := func() *backup.Engine {
		t.Helper()
		e, err := backup.New(cli, backup.Options{
			LocalRoot:   local,
			Root:        folder,
			StatePath:   statePath,
			Mode:        backup.ModeTwoWay,
			DeleteLocal: true,
		})
		if err != nil {
			t.Fatalf("backup.New: %v", err)
		}
		return e
	}

	// 1. First run uploads the local tree (no remote counterpart yet).
	res, err := newEngine().Run(ctx)
	if err != nil {
		t.Fatalf("initial run: %v", err)
	}
	if res.Folders != 1 || res.Uploaded != 1 || res.Downloaded != 0 {
		t.Fatalf("initial run = %+v", res)
	}

	// 2. Remote-only file (another device) is downloaded.
	remoteKids, err := cli.List(ctx, folder)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	docs := findChild(t, remoteKids, "docs", drive.NodeTypeFolder)
	if _, err := cli.Upload(ctx, folder, "from-phone.txt", strings.NewReader("written elsewhere")); err != nil {
		t.Fatalf("remote upload: %v", err)
	}
	res, err = newEngine().Run(ctx)
	if err != nil {
		t.Fatalf("pull run: %v", err)
	}
	if res.Downloaded != 1 || res.Uploaded != 0 {
		t.Fatalf("pull run = %+v", res)
	}
	if got := readFile(t, filepath.Join(local, "from-phone.txt")); got != "written elsewhere" {
		t.Fatalf("downloaded content = %q", got)
	}

	// 3. Remote revision replaces the local copy.
	docsKids, err := cli.List(ctx, docs)
	if err != nil {
		t.Fatalf("list docs: %v", err)
	}
	localFile := findChild(t, docsKids, "local.txt", drive.NodeTypeFile)
	if _, err := cli.UploadRevision(ctx, localFile, strings.NewReader("edited in Drive")); err != nil {
		t.Fatalf("remote revision: %v", err)
	}
	res, err = newEngine().Run(ctx)
	if err != nil {
		t.Fatalf("revision run: %v", err)
	}
	if res.Downloaded != 1 || res.Revised != 0 {
		t.Fatalf("revision run = %+v", res)
	}
	if got := readFile(t, filepath.Join(local, "docs", "local.txt")); got != "edited in Drive" {
		t.Fatalf("content = %q, want the remote revision", got)
	}

	// 4. Remote deletion removes the local file (DeleteLocal is on here).
	remoteKids, err = cli.List(ctx, folder)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if err := cli.Trash(ctx, findChild(t, remoteKids, "from-phone.txt", drive.NodeTypeFile)); err != nil {
		t.Fatalf("remote trash: %v", err)
	}
	res, err = newEngine().Run(ctx)
	if err != nil {
		t.Fatalf("delete run: %v", err)
	}
	if res.DeletedLocal != 1 {
		t.Fatalf("delete run = %+v", res)
	}
	if _, err := os.Stat(filepath.Join(local, "from-phone.txt")); !os.IsNotExist(err) {
		t.Fatalf("local file should be gone: %v", err)
	}

	// 5. Local change goes up; a steady state is a no-op.
	if err := os.WriteFile(filepath.Join(local, "docs", "local.txt"), []byte("edited locally"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = newEngine().Run(ctx)
	if err != nil {
		t.Fatalf("push run: %v", err)
	}
	if res.Revised != 1 || res.Downloaded != 0 {
		t.Fatalf("push run = %+v", res)
	}
	steady, err := newEngine().Run(ctx)
	if err != nil {
		t.Fatalf("steady run: %v", err)
	}
	if steady.Pending() != 0 || len(steady.Conflicts) != 0 {
		t.Fatalf("steady state = %+v", steady)
	}

	// 6. Both sides change: keep both, nothing lost.
	docsKids, err = cli.List(ctx, docs)
	if err != nil {
		t.Fatalf("list docs: %v", err)
	}
	if _, err := cli.UploadRevision(ctx, findChild(t, docsKids, "local.txt", drive.NodeTypeFile),
		strings.NewReader("remote wins?")); err != nil {
		t.Fatalf("remote revision: %v", err)
	}
	if err := os.WriteFile(filepath.Join(local, "docs", "local.txt"), []byte("local wins?"), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(filepath.Join(local, "docs", "local.txt"), future, future); err != nil {
		t.Fatal(err)
	}
	res, err = newEngine().Run(ctx)
	if err != nil {
		t.Fatalf("conflict run: %v", err)
	}
	if len(res.Conflicts) != 1 || res.Downloaded != 1 {
		t.Fatalf("conflict run = %+v", res)
	}
	if got := readFile(t, filepath.Join(local, "docs", "local.txt")); got != "local wins?" {
		t.Fatalf("local file changed: %q", got)
	}
	entries, err := os.ReadDir(filepath.Join(local, "docs"))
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
	copyRel := "docs/" + copies[0]
	if got := readFile(t, filepath.Join(local, "docs", copies[0])); got != "remote wins?" {
		t.Fatalf("conflict copy = %q", got)
	}

	// 7. Follow-up passes before resolving further must be steady: no extra
	//    conflicts, no new conflict copies, and no repeat uploads.
	for pass := 1; pass <= 3; pass++ {
		followUp, err := newEngine().Run(ctx)
		if err != nil {
			t.Fatalf("post-conflict pass %d: %v", pass, err)
		}
		if followUp.Pending() != 0 || len(followUp.Conflicts) != 0 || len(followUp.Failed) != 0 {
			t.Fatalf("post-conflict pass %d not steady = %+v", pass, followUp)
		}
	}
	afterEntries, err := os.ReadDir(filepath.Join(local, "docs"))
	if err != nil {
		t.Fatal(err)
	}
	afterCopies := 0
	for _, e := range afterEntries {
		if strings.Contains(e.Name(), "(conflict ") {
			afterCopies++
		}
	}
	if afterCopies != 1 {
		t.Fatalf("post-conflict local conflict copies = %d, want 1", afterCopies)
	}
	remoteDocs, err := cli.List(ctx, docs)
	if err != nil {
		t.Fatalf("list docs after conflict: %v", err)
	}
	readRemote := func(n *drive.Node) string {
		t.Helper()
		rc, err := cli.Download(ctx, n)
		if err != nil {
			t.Fatalf("download remote %s: %v", n.Name, err)
		}
		defer func() { _ = rc.Close() }()
		b, err := io.ReadAll(rc)
		if err != nil {
			t.Fatalf("read remote %s: %v", n.Name, err)
		}
		return string(b)
	}
	if got := readRemote(findChild(t, remoteDocs, "local.txt", drive.NodeTypeFile)); got != "local wins?" {
		t.Fatalf("remote base after KeepBoth = %q, want local wins?", got)
	}
	if got := readRemote(findChild(t, remoteDocs, filepath.Base(copyRel), drive.NodeTypeFile)); got != "remote wins?" {
		t.Fatalf("remote conflict copy = %q, want remote wins?", got)
	}
}

// findChild returns the named child or fails.
func findChild(t *testing.T, nodes []*drive.Node, name string, typ int) *drive.Node {
	t.Helper()
	for _, n := range nodes {
		if n.Name == name && n.Type == typ {
			return n
		}
	}
	t.Fatalf("child %q (type %d) not found in %d nodes", name, typ, len(nodes))
	return nil
}

// readFile returns a local file's content or fails.
func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

// TestSelectiveSyncSlice checks selective sync against the real server: only the
// included subtree is transferred, and widening the selection later picks up the
// rest without duplicating anything.
func TestSelectiveSyncSlice(t *testing.T) {
	user := os.Getenv("PROTON_TEST_USER")
	pass := os.Getenv("PROTON_TEST_PASSWORD")
	if user == "" || pass == "" {
		t.Skip("PROTON_TEST_USER/PASSWORD not set")
	}
	mailboxPass := os.Getenv("PROTON_TEST_MAILBOX_PASSWORD")
	if mailboxPass == "" {
		mailboxPass = pass
	}
	totp := os.Getenv("PROTON_TEST_TOTP")

	t.Log(auth.Disclosure)

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	apiClient := api.New(api.Config{AppVersion: appVersion})
	if _, err := auth.Login(ctx, apiClient, auth.Credentials{
		Username: user,
		Password: pass,
		TOTP: func() (string, error) {
			if totp == "" {
				return "", fmt.Errorf("account requires 2FA; set PROTON_TEST_TOTP")
			}
			return totp, nil
		},
	}); err != nil {
		t.Fatalf("login: %v", err)
	}
	cli, err := drive.New(ctx, apiClient, mailboxPass)
	if err != nil {
		t.Fatalf("drive client: %v", err)
	}
	root, err := cli.Root(ctx)
	if err != nil {
		t.Fatalf("root: %v", err)
	}

	local := t.TempDir()
	for _, rel := range []string{"keep/a.txt", "keep/nested/b.txt", "skip/c.txt"} {
		p := filepath.Join(local, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(rel), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	folderName := fmt.Sprintf("subatomic-selective-%d", time.Now().Unix())
	folder, err := cli.CreateFolder(ctx, root, folderName)
	if err != nil {
		t.Fatalf("create folder: %v", err)
	}
	t.Cleanup(func() { _ = cli.Trash(ctx, folder) })

	statePath := filepath.Join(t.TempDir(), "index.json")
	run := func(include []string) backup.Result {
		t.Helper()
		e, err := backup.New(cli, backup.Options{
			LocalRoot: local, Root: folder, StatePath: statePath, Include: include,
		})
		if err != nil {
			t.Fatalf("backup.New: %v", err)
		}
		res, err := e.Run(ctx)
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		return res
	}

	// Only "keep" is selected.
	res := run([]string{"keep"})
	if res.Uploaded != 2 || res.Folders != 2 {
		t.Fatalf("selective run = %+v", res)
	}
	kids, err := cli.List(ctx, folder)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(kids) != 1 || kids[0].Name != "keep" {
		t.Fatalf("remote root = %+v, want only keep", kids)
	}
	keepKids, err := cli.List(ctx, kids[0])
	if err != nil {
		t.Fatalf("list keep: %v", err)
	}
	names := map[string]bool{}
	for _, k := range keepKids {
		names[k.Name] = true
	}
	if !names["a.txt"] || !names["nested"] || names["c.txt"] {
		t.Fatalf("keep children = %v", names)
	}

	// Widening the selection uploads the rest, once.
	res = run([]string{"keep", "skip"})
	if res.Uploaded != 1 {
		t.Fatalf("widened run = %+v, want one upload", res)
	}
	kids, err = cli.List(ctx, folder)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(kids) != 2 {
		t.Fatalf("remote root = %+v, want keep and skip", kids)
	}
	// And a third run is a no-op.
	if steady := run([]string{"keep", "skip"}); steady.Pending() != 0 {
		t.Fatalf("steady run = %+v", steady)
	}
}

// TestQuotaSlice verifies the volume usage route the Settings quota line and
// the pre-run space check depend on. The route is undocumented for third-party
// clients, so this slice is the evidence that it answers at all.
func TestQuotaSlice(t *testing.T) {
	user := os.Getenv("PROTON_TEST_USER")
	pass := os.Getenv("PROTON_TEST_PASSWORD")
	if user == "" || pass == "" {
		t.Skip("PROTON_TEST_USER/PASSWORD not set")
	}
	mailboxPass := os.Getenv("PROTON_TEST_MAILBOX_PASSWORD")
	if mailboxPass == "" {
		mailboxPass = pass
	}
	totp := os.Getenv("PROTON_TEST_TOTP")

	t.Log(auth.Disclosure)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	apiClient := api.New(api.Config{AppVersion: appVersion})
	if _, err := auth.Login(ctx, apiClient, auth.Credentials{
		Username: user,
		Password: pass,
		TOTP: func() (string, error) {
			if totp == "" {
				return "", fmt.Errorf("account requires 2FA; set PROTON_TEST_TOTP")
			}
			return totp, nil
		},
	}); err != nil {
		t.Fatalf("login: %v", err)
	}
	cli, err := drive.New(ctx, apiClient, mailboxPass)
	if err != nil {
		t.Fatalf("drive client: %v", err)
	}
	root, err := cli.Root(ctx)
	if err != nil {
		t.Fatalf("root: %v", err)
	}

	u, err := cli.Usage(ctx, root)
	if err != nil {
		t.Fatalf("usage: %v", err)
	}
	if !u.Known() {
		t.Logf("server answered without a limit (used=%d): keep the quota line hidden", u.Used)
		return
	}
	t.Logf("usage: %d of %d bytes used, %d free", u.Used, u.Max, u.Free())
	if u.Used < 0 || u.Used > u.Max {
		t.Fatalf("implausible usage: %+v", u)
	}
}

// TestDownloadTreeSlice round-trips a nested tree: upload with UploadTree,
// download with DownloadTree, compare bytes.
func TestDownloadTreeSlice(t *testing.T) {
	user := os.Getenv("PROTON_TEST_USER")
	pass := os.Getenv("PROTON_TEST_PASSWORD")
	if user == "" || pass == "" {
		t.Skip("PROTON_TEST_USER/PASSWORD not set")
	}
	mailboxPass := os.Getenv("PROTON_TEST_MAILBOX_PASSWORD")
	if mailboxPass == "" {
		mailboxPass = pass
	}
	totp := os.Getenv("PROTON_TEST_TOTP")

	t.Log(auth.Disclosure)

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	apiClient := api.New(api.Config{AppVersion: appVersion})
	if _, err := auth.Login(ctx, apiClient, auth.Credentials{
		Username: user,
		Password: pass,
		TOTP: func() (string, error) {
			if totp == "" {
				return "", fmt.Errorf("account requires 2FA; set PROTON_TEST_TOTP")
			}
			return totp, nil
		},
	}); err != nil {
		t.Fatalf("login: %v", err)
	}
	cli, err := drive.New(ctx, apiClient, mailboxPass)
	if err != nil {
		t.Fatalf("drive client: %v", err)
	}
	root, err := cli.Root(ctx)
	if err != nil {
		t.Fatalf("root: %v", err)
	}

	src := t.TempDir()
	want := map[string][]byte{
		"top.txt":            []byte("top level"),
		"sub/data.bin":       bytes.Repeat([]byte("0123456789"), 500),
		"sub/deep/b.txt":     []byte("deep"),
		"empty-dir/.keep":    []byte(""),
		"unicode-ñ/ñame.txt": []byte("utf8 name"),
	}
	for rel, body := range want {
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	folderName := fmt.Sprintf("subatomic-tree-%d", time.Now().Unix())
	folder, err := cli.CreateFolder(ctx, root, folderName)
	if err != nil {
		t.Fatalf("create folder: %v", err)
	}
	t.Cleanup(func() { _ = cli.Trash(context.Background(), folder) })

	up, err := cli.UploadTree(ctx, folder, src, drive.TreeOptions{})
	if err != nil {
		t.Fatalf("upload tree: %v", err)
	}
	if len(up.Failed) > 0 {
		t.Fatalf("upload failed files: %v (%v)", up.Failed, up.Err)
	}

	dst := t.TempDir()
	res, err := cli.DownloadTree(ctx, folder, dst, drive.DownloadTreeOptions{})
	if err != nil {
		t.Fatalf("download tree: %v", err)
	}
	if len(res.Failed) > 0 {
		t.Fatalf("failed files: %v (%v)", res.Failed, res.Err)
	}
	for rel, body := range want {
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("%s: content mismatch (%d != %d bytes)", rel, len(got), len(body))
		}
	}
	if len(res.Downloaded) != len(want) {
		t.Fatalf("downloaded %d files, want %d", len(res.Downloaded), len(want))
	}
	t.Logf("restored %d files, %d bytes", len(res.Downloaded), res.Bytes)
}
